# API модуля блокчейна

**Статус:** черновик v0.7  
**Основание:** [docs/blockchain.md](blockchain.md)  
**Язык реализации:** C++17  
**Внешние зависимости:** libsodium, LMDB (CBOR реализован вручную, без внешней библиотеки)

---

## 1. Обзор архитектуры

Модуль состоит из слоёв:

```
┌─────────────────────────────────┐
│         Blockchain              │  ← главный фасад
├─────────────────────────────────┤
│          MergeSession           │  ← протокол слияния
├─────────────────────────────────┤
│           Validator             │  ← проверка инвариантов
├─────────────────────────────────┤
│     IStorage / LmdbStorage      │  ← персистентность
├──────────────┬──────────────────┤
│    Crypto    │   Serializer     │  ← примитивы
└──────────────┴──────────────────┘
```

Все публичные классы находятся в пространстве имён `blockchain`.

---

## 2. Пространства имён

```
blockchain          — все публичные типы и классы
blockchain::detail  — вспомогательные типы (не часть публичного API)
```

---

## 3. Примитивные типы

```cpp
namespace blockchain {

// Ed25519 публичный ключ (32 байта)
struct PublicKey {
    std::array<uint8_t, 32> bytes;

    bool operator==(const PublicKey&) const noexcept;
    bool operator< (const PublicKey&) const noexcept;  // для использования в std::map
};

// Ed25519 приватный ключ (64 байта: seed || pubkey, формат libsodium)
struct SecretKey {
    std::array<uint8_t, 64> bytes;
};

// Пара ключей
struct KeyPair {
    PublicKey pub;
    SecretKey sec;
};

// BLAKE2b-256 хеш (32 байта)
struct Hash {
    std::array<uint8_t, 32> bytes;

    bool operator==(const Hash&) const noexcept;
    static Hash zero() noexcept;  // нулевой хеш (для корневого узла)
};

// Ed25519 подпись (64 байта)
struct Signature {
    std::array<uint8_t, 64> bytes;

    bool operator==(const Signature&) const noexcept;
    static Signature null() noexcept;  // нулевая подпись (на время подписи самого блока)
};

// Идентификатор пользователя = публичный ключ корневого узла
using UserId = PublicKey;

// Heap-индекс узла в дереве (0 = корень; max = 2^32 − 2)
using NodeIndex = uint32_t;

// Порядковый индекс блока в ветке (0, 1, 2, ...)
using BlockIndex = uint32_t;

// Unix-время в секундах (UTC)
using Timestamp = int64_t;

} // namespace blockchain
```

---

## 4. Перечисления

```cpp
namespace blockchain {

enum class BlockType : uint8_t {
    DATA,          // пользовательский блок с произвольными данными
    MERGE,         // блок слияния двух веток (blockchain.md §6.4)
    KEY_ROTATION,  // ротация рабочего ключа (blockchain.md §6.6)
    REVOCATION,    // отзыв скомпрометированного узла (blockchain.md §6.7)
    BIRTH,         // рождение узла в ветке родителя (blockchain.md §11.2)
    KEY_REPLACEMENT, // ветка берёт ключ замены (blockchain.md §6.7, правило 9)
    SUMMARY,       // сводка человека: один хеш над вершинами всех веток (blockchain.md §5.6)
};

} // namespace blockchain
```

---

## 5. Структуры данных

### 5.1. Адрес блока

```cpp
struct BlockAddress {
    UserId     user_id;      // публичный ключ корневого узла владельца
    NodeIndex  node_index;   // heap-индекс листового узла ветки
    BlockIndex block_index;  // порядковый индекс блока в ветке

    bool operator==(const BlockAddress&) const noexcept;
};
```

### 5.2. Внешняя ссылка

Используется в поле `external_refs` блока для ссылки на блоки других пользователей.

```cpp
struct ExternalRef {
    BlockAddress address;
    Hash         block_hash;
};
```

### 5.3. Узел дерева

Служебная сущность; пользовательских данных не содержит (blockchain.md §3.3). С 2026-11-02 узел — вывод из блока рождения (у корня — его собственная запись) и отдельно не подписывается: `node_born(birth)`.

```cpp
struct Node {
    NodeIndex  index;               // heap-индекс в дереве
    PublicKey  structural_pubkey;   // структурный ключ (в MVP = working_pubkey)
    PublicKey  working_pubkey;      // рабочий ключ из рождения (до смен ключа)

    BirthRef   birth;               // блок рождения в ветке родителя: номер и хеш (нули у корня)
    Signature  root_sig;            // самоподпись корня; у остальных — нули

    // Вычисляемые свойства (не хранятся отдельно)
    uint32_t  depth()             const noexcept;  // ⌊log₂(index + 1)⌋
    bool      is_root()           const noexcept;  // index == 0
    bool      is_leaf()           const noexcept;  // depth() == 31
    bool      is_left_child()     const noexcept;
    NodeIndex parent_index()      const noexcept;  // (index − 1) / 2
    NodeIndex left_child_index()  const noexcept;  // 2*index + 1
    NodeIndex right_child_index() const noexcept;  // 2*index + 2
};
```

### 5.4. Блок ветки

```cpp
struct Block {
    BlockAddress             address;
    Hash                     prev_hash;          // хеш пред. блока; у index 0 — отпечаток блока рождения (у корня — его записи)
    Timestamp                timestamp_claimed;  // время, заявленное автором
    BlockType                type;
    std::vector<uint8_t>     payload;            // CBOR-payload (структура зависит от type)
    std::vector<ExternalRef> external_refs;      // опциональные ссылки на чужие блоки

    Signature  signature;                        // подпись рабочим ключом ветки
};
```

Подпись у блока одна. Партнёр по слиянию подтверждает блок своим блоком в своей ветке (blockchain.md §6.4); поля со-подписи больше нет, каноническая сериализация от этого не изменилась.

### 5.5. Payload MERGE-блока

Кодируется в CBOR и помещается в `Block::payload` (type == MERGE).

```cpp
struct MergePayload {
    BlockAddress partner_last_address;  // что взято: вершина партнёра, у ответчика — половина инициатора
    Hash         partner_last_hash;     // хеш взятого блока
    Timestamp    merge_timestamp;       // UTC, время слияния по часам автора
    Hash         merkle_root;           // обязательство снимка (blockchain.md §6.5.1)
    uint32_t     validated_depth;       // само-декларированная глубина (blockchain.md §6.5.5)
};
```

CBOR — карта из ключей 0, 1, 2, 3, 5 в порядке полей. Ключ 4 — `hll_hash`, отпечаток счётчика HLL — снят 2026-11-14 и не переиспользуется (blockchain.md §11.12): `decode_merge_payload` читает и карту из шести ключей старых блоков, отбрасывая ключ 4; payload хранится байтами, поэтому отпечатки старых блоков не меняются.

Снимок, которым стороны обмениваются (blockchain.md §6.5.1), — один корень:

```cpp
struct MergeSnapshot {
    Hash merkle_root;
    static MergeSnapshot leaf(const ExternalRef& ref);                    // лист над блоком
    static MergeSnapshot merge(const MergeSnapshot& a, const MergeSnapshot& b); // порядок детей — по байтам корней
};
```

CBOR — `{0: merkle_root}`. `decode_snapshot` читает и снимок до 2026-11-14 — `{0: корень, 1: 2048 байт регистров}`, — отбрасывая регистры.

### 5.6. Payload KEY_ROTATION-блока

```cpp
struct KeyRotationPayload {
    PublicKey new_working_pubkey;  // новый рабочий ключ, вступает в силу
                                   // начиная со следующего блока
};
```

### 5.7. Payload REVOCATION-блока

```cpp
// Блок REVOCATION лежит в ветке предка (blockchain.md §6.7).
struct LastGood {
    BlockIndex index;                // номер последнего верного блока
    Hash       hash;                 // его отпечаток
};

struct RevocationPayload {
    NodeIndex                revoked_node_index; // отзываемый узел
    PublicKey                revoked_pubkey;     // отзываемый ключ
    std::optional<PublicKey> replacement_pubkey; // нет — ветка заморожена
    std::optional<LastGood>  last_good;          // линия хозяина (правило 12); нет — полный стоп-кран;
                                                 // индекс EMPTY_BRANCH_INDEX — верных блоков нет
};
```

### 5.9. Информация о верхушке ветки

Передаётся при инициации слияния (blockchain.md §6.4, шаг 1).

```cpp
struct BranchTipInfo {
    BlockAddress         tip_address;  // адрес последнего блока (или NodeIndex с block_index=−1 если ветка пуста)
    Hash                 tip_hash;     // hash(последнего блока) или отпечаток блока рождения, если ветка пуста
    KeyPath              path;         // путь ключа до узла ветки (для верификации), см. ниже
    std::optional<Block> tip_block;    // последний блок, если есть
};

// Путь ключа (blockchain.md §7.5): узлы не передаются, каждый — то, что говорит
// его блок рождения.
struct KeyPath {
    Node               root;      // запись корня, подписанная им самим
    std::vector<Block> births;    // BIRTH каждого узла пути ниже корня
    std::vector<Block> changes;   // смены ключа узлов пути: KEY_ROTATION, KEY_REPLACEMENT
    std::vector<Block> records;   // REVOCATION-записи, которые называют блоки замены
};

class KeyPathCert {
    static KeyPath   build(const IStorage&, const UserId& chain, NodeIndex node);
    static UserId    verify(const KeyPath&);            // корень, рождения, смены ключа
    static std::vector<Node> nodes(const KeyPath&);     // корень → узел ветки
    static NodeIndex node(const KeyPath&);              // узел ветки
    static PublicKey key_at(const KeyPath&, NodeIndex node, BlockIndex place);
    static PublicKey signer_key(const KeyPath&);        // key_at(узел ветки, сейчас)
};
```

### 5.10. Сводка человека

Содержимое блока `SUMMARY` и состояние ветки (`blockchain.md §5.6`). `KeyedRec` — узел дерева по ключам (раздел 8а) — объявлен здесь же, в `types.h`: его несут содержимое сводки и подтверждение круга.

```cpp
struct KeyedRec {                 // узел дерева по ключам: хеш и число листьев
    Hash     hash{};              // нули у пустого узла
    uint64_t count = 0;
};

struct BranchState {              // состояние одной ветки цепи
    NodeIndex  node;              // узел ветки
    BlockIndex tip_index;         // номер последнего блока
    Hash       tip_hash;          // его отпечаток
    Hash       blocks_root;       // корень Меркла над блоками 0 … tip_index
};

struct SeenCut {                  // подтверждение круга отсечки — ставит отсечка
    uint64_t period;              // длина периода, секунды
    uint64_t epoch;               // номер круга
    KeyedRec root;                // корень круга: хеш и число цепей
};

struct SummaryRef { BlockIndex index; Hash hash; };   // предыдущая сводка ветки

struct SummaryPayload {
    KeyedRec                  state;         // корень дерева человека: хеш и число веток
    std::optional<SummaryRef> prev_summary;  // нет у первой сводки ветки
    std::optional<SeenCut>    seen_cut;
};
```

---

## 6. Иерархия исключений

```cpp
namespace blockchain {

// Базовый класс всех исключений модуля
class BlockchainError : public std::runtime_error {
public:
    explicit BlockchainError(std::string_view msg);
};

// Ошибка криптографической операции (подпись, верификация, генерация ключей)
class CryptoError : public BlockchainError { /* ... */ };

// Нарушение одного из инвариантов (blockchain-api.md §9)
class InvariantError : public BlockchainError {
public:
    // Номер нарушенного инварианта (1–7)
    int invariant_number() const noexcept;
};

// Некорректная подпись
class SignatureError : public InvariantError { /* ... */ };

// Нарушение целостности цепи (prev_hash не совпадает)
class ChainIntegrityError : public InvariantError { /* ... */ };

// Нарушение монотонности времени
class TimestampError : public InvariantError { /* ... */ };

// Запрашиваемый узел не найден в хранилище
class NodeNotFoundError : public BlockchainError {
public:
    NodeIndex missing_index() const noexcept;
};

// Запрашиваемый блок не найден в хранилище
class BlockNotFoundError : public BlockchainError {
public:
    BlockAddress missing_address() const noexcept;
};

// Ошибка операции с хранилищем (I/O, LMDB)
class StorageError : public BlockchainError { /* ... */ };

// Ошибка сериализации / десериализации CBOR
class SerializationError : public BlockchainError { /* ... */ };

// Некорректный аргумент (например, is_leaf() == false для листовой операции)
class InvalidArgumentError : public BlockchainError { /* ... */ };

} // namespace blockchain
```

---

## 7. `Crypto` — криптографические примитивы

Обёртка над libsodium. Все методы — статические. Не содержит состояния.

```cpp
class Crypto {
public:
    Crypto() = delete;

    // Генерация новой пары Ed25519-ключей
    // Бросает: CryptoError
    static KeyPair generate_keypair();

    // Равномерное случайное число от 0 до n − 1 из надёжного источника, без
    // смещения: выпавшие за наибольшим кратным n отбрасываются. Для выборки
    // отсечки (sync.md §13.7): агрегатор не должен знать номера заранее.
    // Бросает: InvalidArgumentError (n == 0)
    static uint64_t random_below(uint64_t n);

    // BLAKE2b-256 хеш произвольных данных
    static Hash hash(std::span<const uint8_t> data) noexcept;

    // Ed25519 подпись данных приватным ключом
    // Бросает: CryptoError
    static Signature sign(std::span<const uint8_t> data, const SecretKey& key);

    // Верификация Ed25519 подписи
    // Возвращает false при невалидной подписи (не бросает)
    static bool verify(std::span<const uint8_t> data,
                       const Signature& sig,
                       const PublicKey& key) noexcept;

    // Хеш узла (по канонической CBOR-сериализации). С 2026-11-02 нужен только корню:
    // отпечаток его записи — начало ветки корня (branch_origin)
    static Hash hash_node(const Node& node);

    // Хеш блока (по канонической CBOR-сериализации, с подписью)
    // Используется как prev_hash, в пломбах и в слиянии
    static Hash hash_block(const Block& block);

    // Печать паролем — сейф ключей корня и предков (blockchain.md §4.5):
    // ключ из пароля — Argon2id, печать — XSalsa20-Poly1305. Запечатанные байты
    // несут всё, что нужно для вскрытия: метку BCSEAL1, цену Argon2id, соль, нонс.
    // moderate — 256 МиБ и около секунды на попытку, для сейфа;
    // interactive — для тестов.
    enum class Strength { interactive, moderate };
    // Бросает: CryptoError
    static std::vector<uint8_t> seal(const std::vector<uint8_t>& plain,
                                     const std::string& passphrase,
                                     Strength strength = Strength::moderate);
    // Бросает: CryptoError — неверный пароль или изменённые байты; одно от
    // другого не отличить
    static std::vector<uint8_t> open_sealed(const std::vector<uint8_t>& sealed,
                                            const std::string& passphrase);
};
```

---

## 8. `Serializer` — CBOR сериализация

Детерминированная кодировка согласно RFC 8949 §4.2.1. Используется внутри `Crypto::hash_*`
и `Storage`. Часть публичного API — для обмена данными по сети при синхронизации.

```cpp
class Serializer {
public:
    Serializer() = delete;

    // Сериализация в CBOR
    // Бросает: SerializationError
    static std::vector<uint8_t> encode(const Node& node);
    static std::vector<uint8_t> encode(const Block& block);
    static std::vector<uint8_t> encode(const BranchTipInfo& tip);

    // Десериализация из CBOR
    // Бросает: SerializationError при неверном формате
    static Node          decode_node (std::span<const uint8_t> data);
    static Block         decode_block(std::span<const uint8_t> data);
    static BranchTipInfo decode_tip  (std::span<const uint8_t> data);
};
```

---

## 8а. `KeyedTree` — дерево по ключам

Дерево, в котором место листа задано битами ключа, а узел несёт хеш и число листьев (`blockchain.md §5.5` — определение, проверки, кодек и проверочные корни). Только структура в памяти: хранение, сеть и блоки — у сводки и отсечки. Заголовок — `keyed_tree.h`.

```cpp
namespace blockchain {

struct KeyedRec {         // объявлен в types.h (раздел 5.10): его несёт и сводка
    Hash     hash{};      // нули у пустого узла
    uint64_t count = 0;
    bool empty() const noexcept { return count == 0; }
    bool operator==(const KeyedRec& o) const noexcept;
};

struct KeyedEntry {
    std::vector<uint8_t> key;     // key_bits / 8 байт
    Hash                 value;
};

struct KeyedProof {
    std::vector<KeyedRec> siblings;          // от листа к корню
};

struct KeyedAbsence {
    std::optional<KeyedEntry> other;         // лист с другим ключом; нет — упёрлись в пустой узел
    std::vector<KeyedRec>     siblings;      // от точки остановки к корню
};

class KeyedTree {
public:
    // Бросает: InvalidArgumentError (key_bits не кратно 8 или 0, длина ключа, повтор ключа)
    KeyedTree(std::vector<KeyedEntry> entries, std::size_t key_bits);

    KeyedRec    root() const noexcept;
    std::size_t size() const noexcept;

    // Нет ключа в дереве — пусто. Бросает: InvalidArgumentError (длина ключа)
    std::optional<KeyedProof> prove(const std::vector<uint8_t>& key) const;
    // Бросает: InvalidArgumentError, если ключ в дереве есть или другой длины
    KeyedAbsence prove_absent(const std::vector<uint8_t>& key) const;
    // Запись на месте index (число записей с меньшим ключом) и её путь.
    // Бросает: InvalidArgumentError, если index >= size()
    std::pair<KeyedEntry, KeyedProof> at(uint64_t index) const;
    // Узел по началу ключа: prefix — биты от корня, пустой — корень. Начало
    // длиннее глубины листа даёт этот лист, если ключ его продолжает, иначе
    // пустой узел. Бросает: InvalidArgumentError (начало длиннее key_bits)
    KeyedRec node(const std::vector<bool>& prefix) const;

    // Проверки без дерева: ими пользуется читатель.
    static KeyedRec leaf_rec(const KeyedEntry& entry) noexcept;
    // Формула узла из двух и более записей; число переходит через 2^64 по
    // модулю — verify и verify_absent такие суммы отвергают.
    static KeyedRec combine(const KeyedRec& left, const KeyedRec& right) noexcept;
    static bool verify(const KeyedEntry& entry, const KeyedProof& proof,
                       const KeyedRec& root, std::size_t key_bits) noexcept;
    static bool verify_absent(const std::vector<uint8_t>& key, const KeyedAbsence& absence,
                              const KeyedRec& root, std::size_t key_bits) noexcept;
    // Сумма чисел у соседей слева; путь против корня не проверяет — это verify.
    static std::optional<uint64_t> index_of(const KeyedEntry& entry, const KeyedProof& proof,
                                            std::size_t key_bits) noexcept;
};

} // namespace blockchain
```

У `KeyedEntry`, `KeyedProof`, `KeyedAbsence` есть сравнение `==`.

**Как держится в памяти.** Записи хранятся отсортированными по ключу в одном буфере. Узлы с двумя непустыми детьми хранятся явно — их на один меньше, чем записей, — каждый вместе с узлом в голове своей цепочки (цепочка — узлы с пустым соседом между ним и его родителем); узлы внутри цепочки пересчитываются на лету. Поэтому `prove`, `prove_absent`, `at` и `node` идут столько шагов, какова глубина, и не пересчитывают дерево. Замер на отладочной сборке: миллион записей с ключами по 256 бит строится за 3,9 с, средняя глубина листа — 21.

**Кодек** (`Serializer`, `blockchain.md §5.5`):

```cpp
static std::vector<uint8_t> encode(const KeyedRec& rec);         // [hash, count] или null
static std::vector<uint8_t> encode(const KeyedProof& proof);     // массив узлов
static std::vector<uint8_t> encode(const KeyedAbsence& absence); // [null | [key, value], узлы]
// Один вид у значения: [hash, 0] и лишние байты — SerializationError
static KeyedRec     decode_keyed_rec    (const uint8_t* data, size_t len);
static KeyedProof   decode_keyed_proof  (const uint8_t* data, size_t len);
static KeyedAbsence decode_keyed_absence(const uint8_t* data, size_t len);
```

Пустой узел с ненулевым хешем закодировать нельзя: `encode` бросает `SerializationError`.

---

## 8б. `Summary` — сводка человека

Чистые функции сводки (`blockchain.md §5.6`), без хранилища; заголовок — `summary.h`.

```cpp
struct SummaryProof {             // «ветка такая-то входит в сводку»
    BranchState branch;
    KeyedProof  path;             // путь в дереве человека (key_bits = 32)
};

class Summary {
public:
    Summary() = delete;
    static constexpr std::size_t kKeyBits = 32;

    // H(0x04 ‖ be32(node) ‖ be32(tip_index) ‖ tip_hash ‖ blocks_root)
    static Hash       branch_value(const BranchState& s) noexcept;
    static KeyedEntry branch_entry(const BranchState& s);          // ключ be32(node)
    // Корень по ведомости. Бросает: InvalidArgumentError (узел дважды)
    static KeyedRec   state_of(const std::vector<BranchState>& manifest);
    // Корень Меркла над блоками ветки №0 … по порядку. Бросает: SerializationError
    static Hash       blocks_root(const std::vector<Block>& blocks);
    // Блок — сводка, ветка входит в её дерево, запись самой вершины стоит
    // сразу перед сводкой. Подпись блока не проверяет.
    static bool verify(const Block& summary, const SummaryProof& proof) noexcept;
};
```

**Кодек** (`Serializer`):

```cpp
static std::vector<uint8_t> encode(const SummaryPayload& payload);  // карта {0, 1, 2?, 3?}
static std::vector<uint8_t> encode(const BranchState& state);       // [node, tip_index, tip_hash, blocks_root]
static std::vector<uint8_t> encode_manifest(const std::vector<BranchState>& manifest); // по возрастанию узла
static std::vector<uint8_t> encode(const SummaryProof& proof);      // [состояние, путь]
// Один вид у значения: ключи по порядку, неизвестных нет, после — ничего.
// Бросает: SerializationError
static SummaryPayload           decode_summary_payload(const uint8_t* data, size_t len);
static BranchState              decode_branch_state  (const uint8_t* data, size_t len);
static std::vector<BranchState> decode_manifest      (const uint8_t* data, size_t len);
static SummaryProof             decode_summary_proof (const uint8_t* data, size_t len);
```

---

## 8в. `ChainProof` — сквозное доказательство

От блока до общепланетарного хеша круга (`sync.md §13.9`); заголовок — `chain_proof.h`.

```cpp
struct ChainProof {
    Block                  block;        // доказываемый блок
    MerkleTree::Proof      in_branch;    // (1) блок → blocks_root его ветки
    BranchState            branch;       //     состояние ветки в сводке
    KeyedProof             in_person;    // (2) ветка → корень сводки
    Block                  summary;      //     блок SUMMARY
    KeyedProof             in_cut;       // (3) сводка → корень круга
    uint64_t               period, epoch;
    std::optional<KeyPath> summary_path; // путь ключа ветки сводки
    std::optional<KeyPath> block_path;   // путь ключа ветки блока
};

enum class ChainProofFailure {           // первая неудачная ступень
    none, not_a_summary, other_chain, other_branch, newer_than_summary,
    branch_mismatch, person_mismatch, outside_window, cut_mismatch,
    summary_path_bad, summary_signature_bad, block_path_bad, block_signature_bad,
};

struct ChainProofResult {
    ChainProofFailure failure;
    bool summary_signature_checked;      // путь приложен и сошёлся
    bool block_signature_checked;
    bool ok() const noexcept;
};

class ChainProofCheck {
public:
    // По шагам, без сети и хранилища; первая неудача — причина.
    static ChainProofResult verify(const ChainProof& proof, const KeyedRec& round_root) noexcept;
    static const char* failure_text(ChainProofFailure f) noexcept;
    // Числа отсечки, нужные ядру для ступени (3): H(0x05 ‖ root_pubkey) и окно [E·P, (E+1)·P).
    static Hash cut_key(const UserId& chain) noexcept;
    static bool cut_window(uint64_t period, uint64_t epoch, Timestamp& from, Timestamp& to) noexcept;
};
```

`Serializer::encode(const ChainProof&)` и `Serializer::decode_chain_proof` — CBOR-массив из десяти значений; лишние байты — `SerializationError`.

---

## 9. `IStorage` / `LmdbStorage` — хранилище

### 9.1. Интерфейс `IStorage`

Абстракция, позволяющая подменять реализацию (в первую очередь для тестов).

```cpp
class IStorage {
public:
    virtual ~IStorage() = default;

    // --- Узлы ---

    // Сохранить узел. Если узел с таким индексом уже существует — перезапись запрещена.
    // Бросает: StorageError, InvalidArgumentError (дубликат)
    virtual void put_node(const UserId& user_id, const Node& node) = 0;

    // Получить узел. Бросает: NodeNotFoundError
    virtual Node get_node(const UserId& user_id, NodeIndex index) const = 0;

    // Проверить наличие узла (не бросает)
    virtual bool has_node(const UserId& user_id, NodeIndex index) const noexcept = 0;

    // --- Блоки ---

    // Сохранить блок. Перезапись запрещена.
    // Бросает: StorageError, InvalidArgumentError (дубликат)
    virtual void put_block(const Block& block) = 0;

    // Получить блок. Бросает: BlockNotFoundError
    virtual Block get_block(const BlockAddress& address) const = 0;

    virtual bool has_block(const BlockAddress& address) const noexcept = 0;

    // Индекс последнего блока ветки. Возвращает std::nullopt если ветка пуста.
    virtual std::optional<BlockIndex> branch_tip_index(
        const UserId& user_id, NodeIndex leaf_index) const noexcept = 0;

    // --- Внешние блоки (чужих пользователей) ---

    virtual void  put_external_block(const Block& block) = 0;
    virtual Block get_external_block(const BlockAddress& address) const = 0;
    virtual bool  has_external_block(const BlockAddress& address) const noexcept = 0;

    // --- Развилки чужих цепей (sync.md §10.11.3) ---

    // Два блока на одном адресе чужой ветки, два рождения на одном месте чужого
    // дерева — вора и хозяина. Не теряется ни один: первый остаётся там, где его
    // находят get_external_block / get_node, следующие лежат рядом в порядке
    // прихода, до kBeside. Какой из них считается — решает Validator по линии хозяина.
    static constexpr std::size_t kBeside = 8;

    // Чужой блок: на место, если адрес свободен, иначе рядом. Когда рядом уже
    // kBeside, место уступает самый новый из тех, для кого gives_way — true, и
    // только если сам блок не уступает: запись в силе вытесняет запись не в силе.
    // false — уже есть или места нет. Бросает: StorageError
    virtual bool keep_external_block(const Block& block,
        const std::function<bool(const Block&)>& gives_way = nullptr) = 0;
    // Все чужие блоки по адресу: тот, что на месте, затем лежащие рядом.
    virtual std::vector<Block> external_blocks_at(const BlockAddress& address) const = 0;
    // Узел чужого дерева: на место, если оно свободно, иначе рядом — другое
    // рождение на том же месте; уступка — как у блоков: стоящее рождение
    // вытесняет нестоящее. false — это рождение уже есть или места нет.
    virtual bool keep_node(const UserId& user_id, const Node& node,
        const std::function<bool(const Node&)>& gives_way = nullptr) = 0;
    // Все узлы на месте: тот, что на месте, затем лежащие рядом.
    virtual std::vector<Node> nodes_at(const UserId& user_id, NodeIndex index) const = 0;

    // --- Ведомости сводок (blockchain.md §5.6) ---

    // Состояния веток, из которых посчитан корень сводки, — рядом с блоком
    // сводки, по её адресу. Перезапись разрешена. Бросает: StorageError
    virtual void put_summary_manifest(const BlockAddress& summary_at,
                                      const std::vector<BranchState>& manifest) = 0;
    // nullopt — ведомости по этому адресу нет. Бросает: StorageError, SerializationError
    virtual std::optional<std::vector<BranchState>> get_summary_manifest(
        const BlockAddress& summary_at) const = 0;

    // --- Транзакции ---

    // RAII-транзакция. Фиксирует при commit(), откатывает при уничтожении без commit().
    class Transaction {
    public:
        virtual ~Transaction() = default;
        virtual void commit() = 0;
    };

    // Начать транзакцию записи (только один одновременный writer — требование LMDB)
    // Бросает: StorageError
    virtual std::unique_ptr<Transaction> begin_write() = 0;
};
```

### 9.2. `LmdbStorage`

Конкретная реализация поверх LMDB.

```cpp
class LmdbStorage : public IStorage {
public:
    // Открыть или создать хранилище по пути к директории.
    // Бросает: StorageError
    explicit LmdbStorage(std::filesystem::path db_path);

    ~LmdbStorage() override;

    // Некопируем, перемещаем
    LmdbStorage(const LmdbStorage&) = delete;
    LmdbStorage& operator=(const LmdbStorage&) = delete;
    LmdbStorage(LmdbStorage&&) noexcept;
    LmdbStorage& operator=(LmdbStorage&&) noexcept;

    // Реализует все методы IStorage
    // ...
};
```

**Структура таблиц LMDB:**

| Таблица | Ключ | Значение |
|---|---|---|
| `nodes` | `(user_id, node_index)` — CBOR | сериализованный `Node` — CBOR |
| `blocks` | `(user_id, node_index, block_index)` — CBOR | сериализованный `Block` — CBOR |
| `external_blocks` | `(user_id, node_index, block_index)` — CBOR | сериализованный `Block` — CBOR |
| `external_beside` | адрес (40 байт) ‖ номер прихода (8 байт) | `Block` чужой цепи рядом с тем, что на адресе (sync.md §10.11.3) |
| `nodes_beside` | `(user_id, node_index)` (36 байт) ‖ номер прихода (8 байт) | `Node` другого рождения на том же месте |

---

## 10. `Validator` — проверка инвариантов

Все методы читают только из переданного хранилища; не изменяют состояния.

```cpp
class Validator {
public:
    explicit Validator(const IStorage& storage);

    // --- Проверка узлов (инварианты 1, 3, 6) ---

    // Корень: самоподпись записи. Остальные: блок рождения тот, что назван,
    // говорит то же, что узел, и подписан ключом родителя на своём месте (key_at).
    // Бросает: SignatureError, ChainIntegrityError, NodeNotFoundError
    void validate_node(const Node& node, const UserId& user_id) const;

    // Проверить полный путь от корня до узла leaf_index.
    // Читает все узлы пути из хранилища.
    // Бросает: SignatureError, NodeNotFoundError, InvariantError
    void validate_path(const UserId& user_id, NodeIndex leaf_index) const;

    // --- Проверка ветки (инварианты 2, 3, 4, 5, 7) ---

    // Проверить один блок:
    //   - prev_hash соответствует предыдущему блоку (или хешу листового узла для index 0);
    //   - подпись блока соответствует рабочему ключу (с учётом KEY_ROTATION);
    //   - timestamp_claimed >= предыдущего.
    // Бросает: SignatureError, ChainIntegrityError, TimestampError
    void validate_block(const Block& block,
                        const Hash& expected_prev_hash,
                        const PublicKey& expected_working_pubkey) const;

    // Узел в силе на месте дерева (sync.md §10.11.3): из рождений там, в порядке
    // прихода (IStorage::nodes_at), первое, что стоит, — слова о родителе нет,
    // или рождение на линии, которую назвал отзыв родителя, или после неё,
    // подписанное его заменой (blockchain.md §6.7, правила 6, 9), — под стоящим
    // родителем, до корня. nullopt — ни одно не стоит или пути нет.
    std::optional<Node> standing_node(const UserId& user_id, NodeIndex index) const;

    // Стоит ли узел на своём месте: стоит родитель, и рождение стоит под отзывом
    // родителя, если он есть (правило 6).
    bool node_stands(const UserId& user_id, const Node& node) const;

    // Блок ли это хозяина ветки под её отзывом (правила 9, 10, 12): отзыва нет;
    // или блок на линии хозяина; или его подписала замена, названная отзывом, —
    // или ключ, на который она сменилась до места блока. Для записи REVOCATION
    // это правило 10: запись считается.
    bool owners_block(const Block& block) const;

    // Запись REVOCATION, назначившая `key` заменой узла: последняя считающаяся
    // у решающего автора (blockchain.md §6.7, правило 9). Из двух записей на одном
    // номере ветки автора — та, что считается.
    std::optional<Block> replacement_record(const UserId& user_id, NodeIndex node_index,
                                            const PublicKey& key) const;

    // Ключ ветки на месте `place`: ключ узла, проведённый через смены ключа
    // блоков до этого места (blockchain.md §6.6, blockchain.md §6.7, правило 9).
    // Бросает: NodeNotFoundError, SignatureError
    PublicKey key_at(const UserId& user_id, NodeIndex node_index, BlockIndex place) const;

    // Проверить всю ветку от блока 0 до конца.
    // Читает блоки из хранилища; отслеживает KEY_ROTATION.
    // Бросает: SignatureError, ChainIntegrityError, TimestampError,
    //          BlockNotFoundError, NodeNotFoundError
    void validate_branch(const UserId& user_id, NodeIndex leaf_index) const;

    // Продолжает ли `more` ветку, как она лежит в хранилище, — до записи
    // (блоки своей ветки, взятые извне хозяином без своей копии, blockchain.md §6.7,
    // правило 12): номера подряд от следующего, prev_hash от верхушки (от узла
    // для пустой ветки), даты не раньше предыдущей и не раньше рождения, подпись
    // ключом ветки на своём месте — по эпохам ключей. Вес блоков не проверяется:
    // под отзывом они могут быть под вопросом или вне линии (правило 11).
    // Бросает: ChainIntegrityError, TimestampError, SignatureError, NodeNotFoundError
    void check_continuation(const UserId& user_id, NodeIndex node_index,
                            const std::vector<Block>& more) const;
};
```

---

## 12. `MergeSession` — протокол двустороннего слияния

Шаги протокола blockchain.md §6.4. Слово каждой стороны стоит блоком в её ветке: инициатор пишет свою половину первым, ответчик читает её и отвечает своей половиной, которая берёт половину инициатора. Диалог поверх этих шагов — `chainsync::MergeDialogue` (sync.md §6.1).

```cpp
class MergeSession {
public:
    MergeSession(IStorage& storage, Validator& validator);

    // Шаг 1а: подготовить BranchTipInfo своей ветки для отправки партнёру.
    // Бросает: NodeNotFoundError, BlockNotFoundError
    BranchTipInfo prepare_tip(const UserId& user_id, NodeIndex leaf_index) const;

    // Шаг 1б: проверить BranchTipInfo партнёра: путь, вершину, отзывы (blockchain.md §6.7 rule 11).
    // Бросает: SignatureError, ChainIntegrityError, NodeNotFoundError, RevocationError
    void verify_partner_tip(const BranchTipInfo& partner_tip) const;

    // Шаг 1в: вершина партнёра не из будущего (blockchain.md §9.4).
    // Бросает: TimestampError
    void check_partner_time(const BranchTipInfo& partner_tip, Timestamp now) const;

    // Снимок ветки для обмена: сохранённый, если ветка уже сливалась, иначе лист
    // над вершиной (blockchain.md §6.5.1).
    // Бросает: InvalidArgumentError (пустая ветка), StorageError, BlockNotFoundError
    MergeSnapshot snapshot_for(const UserId& user_id, NodeIndex leaf_index) const;

    // Можно ли этой ветке начать двусторонний акт (blockchain.md §6.7).
    // Бросает: RevocationError
    void check_own_branch(const UserId& user_id, NodeIndex leaf_index,
                          const KeyPair& own_working_keypair) const;

    // Шаг 2: записать свою половину — MERGE-блок сразу за own_tip, берущий partner_tip.
    // Объединяет снимки, коммитит merkle_root, сохраняет выросший снимок.
    // Блок подписан и лежит в ветке сразу; потом к нему ничего не добавляется.
    // Бросает: CryptoError, StorageError, NodeNotFoundError, RevocationError,
    //          ChainIntegrityError (ветка ушла дальше own_tip),
    //          InvalidArgumentError (своя или партнёрская ветка пуста)
    Block write_half(const BranchTipInfo& own_tip,
                     const BranchTipInfo& partner_tip,
                     const MergeSnapshot& partner_snapshot,
                     const KeyPair&       own_working_keypair,
                     Timestamp            merge_timestamp,
                     uint32_t             validated_depth);

    // Шаг 3: прочитать половину партнёра, прежде чем ответить или принять ответ:
    // MERGE-блок сразу за partner_tip, берёт own_tip, время в пределах kClockSlack
    // от now, коммитит merged — объединение обоих до-слиянных снимков.
    // own_tip ответчика — его вершина; инициатора — tip_after(своя вершина, своя половина).
    // Подпись половины не проверяется: её проверяет тот, кто половину считает
    // (вход агрегатора и читатель, blockchain.md §6.4).
    // Бросает: ChainIntegrityError, TimestampError, SerializationError,
    //          InvalidArgumentError (пустая ветка партнёра)
    void check_partner_half(const Block& half, const BranchTipInfo& own_tip,
                            const BranchTipInfo& partner_tip, Timestamp now,
                            const MergeSnapshot& merged) const;

    // Вершина tip, ушедшая на half: это берёт половина ответчика.
    static BranchTipInfo tip_after(const BranchTipInfo& tip, const Block& half);

    // Шаг 4 (необязательный): сохранить путь и вершину партнёра у себя. Идемпотентен.
    // Бросает: StorageError
    void import_partner_data(const BranchTipInfo& partner_tip);
};
```

**Типичный порядок вызовов:**

```
Alice (инициатор)                     Bob (ответчик)
prepare_tip()  ──── tip, snapshot ──►  verify_partner_tip()
verify_partner_tip() ◄── tip, snapshot ── prepare_tip()
write_half()   ────── половина ─────►  check_partner_half()
                                       write_half(tip_after(её tip, её половина))
check_partner_half() ◄──── ответ ─────
```

---

## 13. `Blockchain` — основной фасад

Точка входа для всех операций прикладного кода.

```cpp
class Blockchain {
public:
    // storage и validator должны жить не меньше Blockchain
    Blockchain(IStorage& storage, Validator& validator);

    // ─── Идентичность (blockchain.md §6.1) ──────────────────────────────────────────────

    // Создать корневой узел (index 0) с самоподписью.
    // Сохраняет узел в хранилище.
    // Бросает: CryptoError, StorageError, InvalidArgumentError (уже существует)
    Node create_identity(const KeyPair& root_keypair);

    // ─── Дерево узлов (blockchain.md §6.2) ──────────────────────────────────────────────

    // Убедиться, что все узлы от корня до leaf_index существуют.
    // Для отсутствующих узлов вызывает key_for(node_index) → KeyPair, создаёт и сохраняет узел.
    // Возвращает только вновь созданные узлы в порядке корень→лист.
    // Бросает: CryptoError, StorageError, NodeNotFoundError (корень не найден),
    //          InvalidArgumentError (leaf_index не является листом, т.е. depth != 31)
    std::vector<Node> ensure_path(
        const UserId&                          user_id,
        NodeIndex                              leaf_index,
        std::function<KeyPair(NodeIndex)>      key_for,
        Timestamp                              timestamp = 0   // время блоков рождения
    );

    // Получить узел. Бросает: NodeNotFoundError
    Node get_node(const UserId& user_id, NodeIndex index) const;

    // Получить путь (список узлов) от корня до leaf_index из хранилища.
    // Бросает: NodeNotFoundError (если хотя бы один узел пути отсутствует)
    std::vector<Node> get_path(const UserId& user_id, NodeIndex leaf_index) const;

    // ─── Операции с веткой ────────────────────────────────────────────────

    // Хеш верхушки ветки: hash(последнего блока) или hash(листового узла) если ветка пуста.
    // Бросает: NodeNotFoundError
    Hash branch_tip_hash(const UserId& user_id, NodeIndex leaf_index) const;

    // Добавить DATA-блок в ветку (blockchain.md §6.3).
    // Определяет prev_hash автоматически через branch_tip_hash().
    // Подписывает рабочим ключом; отслеживает KEY_ROTATION в ветке.
    // Бросает: CryptoError, StorageError, NodeNotFoundError,
    //          InvalidArgumentError (leaf_index не листовой)
    Block append_data_block(
        const UserId&           user_id,
        NodeIndex               leaf_index,
        std::vector<uint8_t>    payload,
        const KeyPair&          working_keypair,
        Timestamp               timestamp
    );

    // Ротация рабочего ключа (blockchain.md §6.6): добавляет KEY_ROTATION-блок.
    // Подписывается old_working_keypair; все следующие блоки должны использовать new_keypair.
    // Бросает: CryptoError, StorageError, NodeNotFoundError
    Block rotate_key(
        const UserId&  user_id,
        NodeIndex      leaf_index,
        const KeyPair& old_working_keypair,
        const KeyPair& new_keypair,
        Timestamp      timestamp
    );

    // Отзыв ключа узла записью в ветке предка (blockchain.md §6.7): по умолчанию —
    // родителя, выше — по желанию. replacement_pubkey нет — стоп-кран;
    // last_good — отпечаток последнего верного блока отзываемой ветки,
    // он обязан быть в этом хранилище (правило 12); без своей копии ветки
    // его вместе с блоками до него приносит restore_branch.
    // Бросает: CryptoError, StorageError, NodeNotFoundError, RevocationError,
    //          InvalidArgumentError
    Block revoke_node(
        const UserId&                   user_id,
        NodeIndex                       revoked_node_index,
        const std::optional<PublicKey>& replacement_pubkey,
        NodeIndex                       ancestor_index,
        const KeyPair&                  ancestor_keypair,
        Timestamp                       timestamp,
        const std::optional<Hash>&      last_good = std::nullopt
    );

    // Ветка берёт ключ, назначенный отзывом (blockchain.md §6.7, правило 9): блок
    // KEY_REPLACEMENT сразу за линией хозяина, подписанный заменой и называющий
    // запись. Копия ветки должна кончаться на линии.
    // Бросает: RevocationError (замена не ждёт этого ключа, линии нет, копия не
    //          кончается на линии, записи нет), StorageError
    Block take_replacement(const UserId& user_id, NodeIndex node_index,
                           const KeyPair& replacement, Timestamp timestamp);

    // Блоки своей ветки, взятые извне (агрегатор, партнёр), — для хозяина без
    // своей копии (blockchain.md §6.7, правило 12): линия до блока, который он
    // узнаёт как последний верный. Блоки продолжают копию ветки в этом хранилище
    // по порядку (с №0 для пустой); все проходят Validator::check_continuation,
    // прежде чем записывается хоть один.
    // Бросает: ChainIntegrityError, TimestampError, SignatureError,
    //          NodeNotFoundError, StorageError
    void restore_branch(const UserId& user_id, NodeIndex node_index,
                        const std::vector<Block>& blocks);

    // ─── Сводка человека (blockchain.md §5.6, blockchain.md §6.8) ─────────

    // Состояния всех веток цепи с блоками, по возрастанию узла; вершина — до
    // своего блока с номером `before` (при before == 0 её нет).
    // Бросает: StorageError, NodeNotFoundError, BlockNotFoundError
    std::vector<BranchState> branch_states(const UserId& user_id, NodeIndex vertex,
                                           BlockIndex before) const;
    // Пишет сводку следующим блоком ветки `vertex` — не раньше блока, за которым
    // она стоит, — и сохраняет её ведомость.
    // Бросает: CryptoError, StorageError, NodeNotFoundError, RevocationError,
    //          InvalidArgumentError (неверный номер узла)
    Block write_summary(const UserId& user_id, NodeIndex vertex,
                        const KeyPair& working_keypair, Timestamp timestamp,
                        std::optional<SeenCut> seen_cut = std::nullopt);
    // Последняя сводка ветки, если есть. Бросает: StorageError
    std::optional<Block> last_summary(const UserId& user_id, NodeIndex vertex) const;
    // Доказательство по сохранённой ведомости.
    // Бросает: BlockNotFoundError (нет блока или ведомости),
    //          InvalidArgumentError (не сводка; ветки в сводке нет),
    //          ChainIntegrityError (ведомость не даёт корня сводки)
    SummaryProof prove_branch(const BlockAddress& summary_at, NodeIndex node) const;
    // Ступень (1) сквозного доказательства (sync.md §13.9): путь Меркла своего
    // блока в дереве над блоками его ветки 0 … tip_index, как их называет сводка.
    // Бросает: BlockNotFoundError (нет блока, сводки или ведомости),
    //          InvalidArgumentError (не сводка цепи; ветки в ней нет; блок новее сводки),
    //          ChainIntegrityError (блоки здесь не дают корня сводки)
    MerkleTree::Proof prove_block(const BlockAddress& block_at,
                                  const BlockAddress& summary_at) const;

    // ─── Чтение ───────────────────────────────────────────────────────────

    // Бросает: BlockNotFoundError
    Block get_block(const BlockAddress& address) const;

    // Все блоки ветки от индекса 0 до верхушки в порядке возрастания.
    // Бросает: NodeNotFoundError, BlockNotFoundError
    std::vector<Block> get_branch(const UserId& user_id, NodeIndex leaf_index) const;

    // ─── Валидация ────────────────────────────────────────────────────────

    // Проверить путь узлов от корня до leaf_index.
    // Делегирует Validator::validate_path().
    // Бросает: SignatureError, NodeNotFoundError
    void validate_path(const UserId& user_id, NodeIndex leaf_index) const;

    // Проверить всю ветку (путь + все блоки).
    // Делегирует Validator::validate_branch().
    // Бросает: SignatureError, ChainIntegrityError, TimestampError,
    //          BlockNotFoundError, NodeNotFoundError
    void validate_branch(const UserId& user_id, NodeIndex leaf_index) const;

private:
    IStorage&  storage_;
    Validator& validator_;
};
```

---

## 14. Вспомогательные свободные функции

```cpp
namespace blockchain {

// Вычислить последовательность heap-индексов узлов от корня до target_index включительно.
// Результат: [0, ..., target_index], длина == depth(target_index) + 1.
std::vector<NodeIndex> path_indices(NodeIndex target_index) noexcept;

// Глубина узла: ⌊log₂(index + 1)⌋
uint32_t node_depth(NodeIndex index) noexcept;

// Является ли узел листовым (depth == 31)
bool is_leaf_node(NodeIndex index) noexcept;

} // namespace blockchain
```

---

## 15. Сценарии использования (псевдокод)

### Создание идентичности и первого блока

```cpp
LmdbStorage storage("/data/my_blockchain");
Validator   validator(storage);
Blockchain  bc(storage, validator);

KeyPair root_kp = Crypto::generate_keypair();
bc.create_identity(root_kp);                     // создать корневой узел

NodeIndex leaf = /* выбранный heap-индекс */;
bc.ensure_path(root_kp.pub, leaf, [](NodeIndex n) {
    return Crypto::generate_keypair();           // генерировать ключ для каждого нового узла
});

bc.append_data_block(root_kp.pub, leaf, payload, working_kp, now());
```

### Слияние двух пользователей

```cpp
MergeSession session_alice(storage_alice, validator_alice);
MergeSession session_bob  (storage_bob,  validator_bob);

// Шаг 1: обмен информацией о верхушках
BranchTipInfo tip_alice = session_alice.prepare_tip(alice_id, leaf_alice);
BranchTipInfo tip_bob   = session_bob.prepare_tip  (bob_id,   leaf_bob);

session_alice.verify_partner_tip(tip_bob);
session_bob.verify_partner_tip  (tip_alice);

MergeSnapshot snap_alice = session_alice.snapshot_for(alice_id, leaf_alice);
MergeSnapshot snap_bob   = session_bob.snapshot_for  (bob_id,   leaf_bob);
MergeSnapshot merged     = MergeSnapshot::merge(snap_alice, snap_bob);

// Шаг 2: Алиса пишет свою половину
Block half = session_alice.write_half(tip_alice, tip_bob, snap_bob,
                                      alice_working_kp, now(), depth);

// Шаг 3: Боб читает её и отвечает своей половиной, которая берёт половину Алисы
session_bob.check_partner_half(half, tip_bob, tip_alice, now(), merged);
BranchTipInfo after_half = MergeSession::tip_after(tip_alice, half);
Block answer = session_bob.write_half(tip_bob, after_half, snap_alice,
                                      bob_working_kp, now(), depth);

// Алиса читает ответ
session_alice.check_partner_half(answer, after_half, tip_bob, now(), merged);
```

---

## 16. Открытые вопросы API

Следующие вопросы унаследованы из `blockchain.md §11` и влияют на API:

| # | Вопрос | Влияние на API |
|---|---|---|
| 11.1 | Где размещается REVOCATION-блок | Сигнатура `Blockchain::revoke_node()` может измениться |
| 11.2 | Защита от фальшивых поддеревьев | Возможно добавление `Blockchain::finalize_node()` (свидетельствование) |
| 11.3 | Gossip об отзывах | API модуля не меняет: склад отзывов, `sync.md §7.2` |
| 11.4 | Отказоустойчивость группового слияния | `MergeSession` потребует timeout/retry параметры |
| 11.5 | Восстановление мастер-идентичности | Поле `master_key_version` в `Node` зарезервировано |
| 11.7 | Ротация структурного ключа | Не покрывается MVP API; `Node::structural_pubkey` зарезервировано |

---

## 17. История изменений

- **v0.15** — сквозное доказательство (решение участника 2026-11-14, `sync.md §13.9`): `ChainProof`, `ChainProofFailure`, `ChainProofResult`, `ChainProofCheck` (раздел 8в), кодек в `Serializer`, `Blockchain::prove_block`.
- **v0.14** — `Crypto::random_below` для выборочной проверки отсечки (решение участника 2026-11-14, `sync.md §13.7`).
- **v0.13** — сводка человека (решение участника 2026-11-14, `blockchain.md §5.6`): `BlockType::SUMMARY`, `BranchState`, `SeenCut`, `SummaryRef`, `SummaryPayload` (раздел 5.10; `KeyedRec` переехал в `types.h`); `Summary`, `SummaryProof` и их кодек (раздел 8б); `IStorage::put_summary_manifest`, `IStorage::get_summary_manifest`, таблица `summaries`; `Blockchain::branch_states`, `Blockchain::write_summary`, `Blockchain::last_summary`, `Blockchain::prove_branch`.
- **v0.12** — дерево по ключам (решение участника 2026-11-14, `blockchain.md §5.5`): `KeyedTree`, `KeyedRec`, `KeyedEntry`, `KeyedProof`, `KeyedAbsence` (раздел 8а); кодек узла, пути и отсутствия в `Serializer`.
- **v0.11** — счётчик HLL снят (решение участника 2026-11-14, `blockchain.md §11.12`): `HllSketch` удалён; `MergeSnapshot` — один `merkle_root`, без `hll`, `sketch_hash()`, `estimate()`; `MergePayload` без `hll_hash`; `write_half` и `check_partner_half` работают с одним корнем.
- **v0.10** — печать паролем (решение участника 2026-11-13, `blockchain.md §4.5`): `Crypto::seal`, `Crypto::open_sealed`, `Crypto::Strength`.
- **v0.9** — уступка мест рядом: `keep_external_block` и `keep_node` с правилом уступки; `Validator::owners_block`, `Validator::node_stands`; сменённый ключ замены признаётся в правилах 6 и 10 (`sync.md §10.11.3`).
- **v0.8** — развилки чужих цепей (решение участника 2026-11-13, `sync.md §10.11.3`): `IStorage::keep_external_block`, `IStorage::external_blocks_at`, `IStorage::keep_node`, `IStorage::nodes_at`, `IStorage::kBeside`; таблицы `external_beside` и `nodes_beside`; `Validator::standing_node`; записи на номере читаются все, считается первая по правилу 10; рождения и записи замены ищутся по отпечатку; `birth_stands` принимает рождение заменой после линии.
- **v0.7** — блок замены (решение участника 2026-11-02, `blockchain.md §6.7`, правило 9): `Blockchain::take_replacement`, `Validator::replacement_record`; в `BranchRevocationStatus` — `awaiting_replacement`, `line`, `continuation_off_line`; эпоха замены начинается только её блоком.
- **v0.6** — узел без подписи (решение участника 2026-11-02, `blockchain.md §11.2`): `Node::parent_hash` и `Node::parent_sig` убраны, `Node::root_sig` — самоподпись корня; узел — вывод из блока рождения (`node_born`), начало ветки — `branch_origin`. `KeyPath` = {root, births, changes, records}, `RevocationCertificate` и `BranchTipInfo` несут его; `KeyPathCert::key_at`, `Validator::key_at`. `BlockType::KEY_REPLACEMENT`, `ReplacementPayload`. `verify_node_path` и `check_birth` убраны.
- **v0.5** — линия без своей копии ветки (2026-11-02, `blockchain.md §6.7`, правило 12): `Validator::check_continuation`, `Blockchain::restore_branch`.
- **v0.4** — отзыв без даты (2026-10-30, `blockchain.md §6.7`): `compromised_since` убран из `RevocationPayload`, `RevocationState` и `revoke_node`.
- **v0.3** — рождение узла блоком (2026-10-30, `blockchain.md §11.2`): `BlockType::BIRTH`, `BirthRef`, `BirthPayload`; `Node::created_at` убран; `KeyPath`, `RevocationCertificate`, `BranchTipInfo` несут `births`.
- **v0.2** — подпись партнёра в слиянии стала блоком (2026-10-30, `blockchain.md §6.4`): `MergeSession` переписан под `write_half` и `check_partner_half`; убраны `Block::co_signature`, `Seal`, `SealMode`, `SealManager`, таблица `seals`, `validate_seal`, `validate_co_signature`. Разделы 5.8 и 11 закрыты, их номера не переиспользуются.
- **v0.1** — первая версия API. Покрывает MVP-операции: идентичность, дерево узлов, ветки, слияние, ротация ключа, отзыв, валидация, пломбы.
