#!/usr/bin/env bash
# ─────────────────────────────────────────────────────────────────────────────
# Демо ключей: сейф и украденный ключ (blockchain.md §4.5, blockchain.md §6.7,
# sync.md §10.11).
#
# Показывает вживую:
#   • blockchain.md §4.5 — файлы ключей читает только хозяин; ключи корня и
#     предков лежат в сейфе под паролем, на устройстве — ключ ветки; отзыв и
#     новая ветка берут --safe, неверный пароль сейф не открывает;
#   • sync.md §10.11.7 — вор унёс копию устройства с сейфом в стороне: у него
#     только ключи веток. Он пишет в основную ветку, хозяин — в другую и
#     слышит о чужих блоках; потом хозяин пишет в основную и слышит о
#     развилке, пока не отзовёт ключ ветки ключом из сейфа;
#   • sync.md §10.11.7 — вор унёс устройство без сейфа и ключом родителя
#     замораживает лист: хозяин слышит о записи, которой не писал, отрезает
#     ключ родителя ключом деда по своей линии, и лист снова выкладывается;
#   • то же с узлом, который вор ключом родителя заводит на свободном месте;
#   • то же с ключом корня, который отозвать некому (blockchain.md §11.5);
#   • sync.md §10.3 — отвечающий в слиянии подтягивает отзывы партнёра и
#     судит их сам: запись вора, отрезанная хозяином, слиянию не мешает.
#
# Самодостаточно: свой агрегатор на отдельном порту, временная папка, уборка.
#
# Запуск:   docs/pilot/keys-demo.sh            (собери проект: cmake --build build)
#           PORT=19400 docs/pilot/keys-demo.sh
#
# Годится и как дымовой тест: в конце проверяет исходы и падает при расхождении.
# ─────────────────────────────────────────────────────────────────────────────
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BUILD="${BUILD:-$here/../../build}"
BC="$BUILD/modules/cli/bc"
AGG="$BUILD/modules/aggregator/aggregator_server"
for bin in "$BC" "$AGG"; do
    [[ -x "$bin" ]] || { echo "не найден $bin — соберите: cmake --build \"$BUILD\"" >&2; exit 1; }
done
PORT="${PORT:-19380}"
VIA="http://localhost:$PORT"

work="$(mktemp -d)"
agg_pid=""
serve_pid=""
cleanup() {
    [[ -n "$serve_pid" ]] && kill "$serve_pid" 2>/dev/null || true
    [[ -n "$agg_pid" ]] && kill "$agg_pid" 2>/dev/null || true
    rm -rf "$work"
}
trap cleanup EXIT

hr()  { printf '\n\033[1m── %s ──\033[0m\n' "$1"; }
say() { printf '   %s\n' "$*"; }
show() { sed -e '/^Generating/d' -e '/^Data:/d' -e "s|$work/||g" -e 's/^/   /'; }

bcx() { local who="$1"; shift; "$BC" --data-dir "$work/$who" "$@"; }
chain_of() { bcx "$1" identity show | sed -n 's/.*User ID: //p'; }
# Всё, что команда сказала, вместе с предупреждениями; отказ — тоже исход.
run() { local who="$1"; shift; bcx "$who" "$@" 2>&1 || true; }
count() { printf '%s\n' "$1" | grep -c -- "$2" || true; }
keys_on() { printf '%s .key, %s .pub' "$(ls "$work/$1/keys" | grep -c '\.key$' || true)" \
                                      "$(ls "$work/$1/keys" | grep -c '\.pub$' || true)"; }

fail=0
check() { # описание, факт, ожидание
    if [[ "$2" == "$3" ]]; then printf '   ✓ %s\n' "$1"
    else printf '   ✗ %s: получили «%s», ждали «%s»\n' "$1" "$2" "$3"; fail=1; fi
}

LEAF=2147483647      # лист: ветка, которой пишут каждый день
PARENT=1073741823    # его родитель
GRAND=536870911      # дед
SIB=2147483648       # соседний лист под тем же родителем
export BC_PASSPHRASE='пароль сейфа из демо'   # иначе bc спросит его с терминала
CLEAN="на $VIA в вашей цепи нет ничего, что написано не на этом устройстве"

# ── Агрегатор ────────────────────────────────────────────────────────────────
hr "агрегатор на $VIA"
"$AGG" --port "$PORT" --db "$work/agg" >"$work/agg.log" 2>&1 &
agg_pid=$!
for _ in $(seq 1 40); do
    curl -sf -o /dev/null "$VIA/stats" && break || sleep 0.25
done
say "поднят (pid $agg_pid)"

start() { # личность, путь ключа и первый блок ветки на агрегаторе
    local who="$1"; shift
    bcx "$who" identity create "$@" >/dev/null 2>&1
    bcx "$who" keypath publish --via "$VIA" >/dev/null 2>&1
    bcx "$who" block stub --via "$VIA" >/dev/null 2>&1
}

# ── 1. Сейф ──────────────────────────────────────────────────────────────────
hr "Анна: ключи на устройстве"
start anna
say "папка ключей $(stat -c '%a' "$work/anna/keys"), файлы: $(stat -c '%a' "$work/anna/keys/"*.key | sort -u | tr '\n' ' ')"
check "чужого в цепи нет" "$(run anna keys check --via "$VIA")" "$CLEAN"
check "файлы ключей читает только хозяйка" \
      "$(stat -c '%a' "$work/anna/keys") $(stat -c '%a' "$work/anna/keys/"*.key | sort -u | tr '\n' ' ')" "700 600 "
chmod 644 "$work/anna/keys/$LEAF.key"
bcx anna identity show >/dev/null
check "открытый файл ключа любая команда закрывает" "$(stat -c '%a' "$work/anna/keys/$LEAF.key")" "600"

hr "Анна убирает ключи корня и предков в сейф"
OUT="$(run anna keys safe --safe "$work/anna-safe.bin")"; printf '%s\n' "$OUT" | show
check "в сейф ушёл 31 ключ" "$(count "$OUT" 'ушло ключей: 31')" "1"
check "на устройстве — ключ ветки и открытые половины" "$(keys_on anna)" "1 .key, 31 .pub"
check "сейф читает только хозяйка" "$(stat -c '%a' "$work/anna-safe.bin")" "600"
check "повседневная запись сейфа не просит" \
      "$(count "$(run anna concept add 'запись после сейфа' --via "$VIA")" 'Uploaded')" "1"

hr "Анна заменяет ключ листа: ключ родителя — из сейфа"
OUT="$(run anna revoke create --node $LEAF --replace --last-good tip --via "$VIA")"; printf '%s\n' "$OUT" | show
check "без сейфа отзыва нет — bc говорит, где ключ" "$(count "$OUT" 'лежит в сейфе — добавьте --safe')" "1"
OUT="$(BC_PASSPHRASE='не тот' run anna revoke create --node $LEAF --replace --last-good tip \
        --safe "$work/anna-safe.bin" --via "$VIA")"; printf '%s\n' "$OUT" | show
check "чужой пароль сейф не открывает" "$(count "$OUT" 'не открылся: неверный пароль')" "1"
OUT="$(run anna revoke create --node $LEAF --replace --last-good tip --safe "$work/anna-safe.bin" --via "$VIA")"
printf '%s\n' "$OUT" | grep -E 'revocation block|replacement block|Published' | show
check "с сейфом отзыв выложен" "$(count "$OUT" 'Published')" "1"
check "ключ замены пишет" "$(count "$(run anna concept add 'ключом замены' --via "$VIA")" 'Uploaded')" "1"

hr "Анна заменяет ключ родителя ключом деда: новый ключ ложится в сейф"
OUT="$(run anna revoke create --node $PARENT --ancestor $GRAND --replace --last-good tip \
        --safe "$work/anna-safe.bin" --via "$VIA")"
printf '%s\n' "$OUT" | grep -E 'revocation block|replacement block|Published' | show
check "на устройстве от нового ключа родителя — открытая половина" \
      "$(ls "$work/anna/keys" | grep -E "^$PARENT\." | tr '\n' ' ')" "$PARENT.pub "

hr "Анна заводит соседнюю ветку: ключ родителя — из сейфа"
OUT="$(run anna branch init $SIB)"; printf '%s\n' "$OUT" | show
check "без сейфа ветки нет и лишних файлов нет" \
      "$(count "$OUT" 'лежит в сейфе') $(ls "$work/anna/keys" | grep -c "^$SIB\." || true)" "1 0"
OUT="$(run anna branch init $SIB --safe "$work/anna-safe.bin")"; printf '%s\n' "$OUT" | show
check "с сейфом ветка заведена" "$(count "$OUT" "Branch $SIB initialized")" "1"
check "и пишет" "$(count "$(run anna block stub --leaf $SIB --via "$VIA")" 'Uploaded')" "1"
OUT="$(run anna keys list --safe "$work/anna-safe.bin")"; printf '%s\n' "$OUT" | head -3 | show
check "где какие ключи" "$(printf '%s\n' "$OUT" | head -1)" "на устройстве ключей: 2, в сейфе: 31"

hr "Анна возвращает ключи из сейфа"
OUT="$(run anna keys restore --safe "$work/anna-safe.bin")"; printf '%s\n' "$OUT" | show
check "все ключи снова на устройстве" "$(keys_on anna)" "33 .key, 0 .pub"

# ── 2. Чужие блоки и развилка ───────────────────────────────────────────────
hr "Борис заводит цепь сразу с сейфом и вторую ветку; вор копирует его устройство"
start boris --safe "$work/boris-safe.bin"
run boris branch init $SIB --safe "$work/boris-safe.bin" >/dev/null
run boris block stub --leaf $SIB --via "$VIA" >/dev/null
check "у Бориса на устройстве ключи двух веток" "$(keys_on boris)" "2 .key, 31 .pub"
cp -a "$work/boris" "$work/thief-b"
say "у вора: $(keys_on thief-b), сейфа нет"
run thief-b concept add 'запись вора' --via "$VIA" | grep -v '^block #' | show

hr "Борис пишет только во вторую ветку"
OUT="$(run boris concept add 'запись Бориса' --leaf $SIB --via "$VIA")"; printf '%s\n' "$OUT" | grep -v '^block #' | show
check "Борис слышит о чужих блоках основной ветки" "$(count "$OUT" "у ветки $LEAF блоки после №0")" "1"
check "то же — по проверке без записи" \
      "$(count "$(run boris keys check --via "$VIA")" "у ветки $LEAF блоки после №0")" "1"

hr "Борис пишет в основную ветку"
OUT="$(run boris concept add 'запись Бориса' --via "$VIA")"; printf '%s\n' "$OUT" | grep -v '^block #' | show
check "Борис слышит о развилке своей ветки" "$(count "$OUT" "у ветки $LEAF на №1 два разных блока")" "1"
OUT="$(run boris concept add 'ещё запись' --via "$VIA")"
check "и при следующей выкладке тоже" "$(count "$OUT" 'два разных блока')" "1"
check "вору третьего блока на ветку не дают" \
      "$(count "$(run thief-b concept add 'вор ещё' --via "$VIA")" 'forked there already')" "1"

hr "Борис отзывает ключ ветки ключом родителя из сейфа"
OUT="$(run boris revoke create --node $LEAF --replace --last-good tip --safe "$work/boris-safe.bin" --via "$VIA")"
printf '%s\n' "$OUT" | grep -E 'revocation block|replacement block|Published' | show
OUT="$(run boris concept add 'после отзыва' --via "$VIA")"; printf '%s\n' "$OUT" | grep -v '^block #' | show
check "ключ замены пишет, предупреждения нет" "$(count "$OUT" 'Uploaded') $(count "$OUT" 'внимание')" "1 0"
check "старый ключ у вора больше не пишет" \
      "$(count "$(run thief-b concept add 'вор после отзыва' --via "$VIA")" 'refused\|revoked')" "1"
check "чужого в цепи больше нет" "$(run boris keys check --via "$VIA")" "$CLEAN"

# ── 3. Чужая запись ──────────────────────────────────────────────────────────
hr "Вера без сейфа; вор с её устройства замораживает лист ключом родителя"
start vera
run vera concept add 'до кражи' --via "$VIA" >/dev/null
cp -a "$work/vera" "$work/thief-v"
run thief-v revoke create --node $LEAF --via "$VIA" | grep -E 'Published' | show
OUT="$(run vera concept add 'после кражи' --via "$VIA")"; printf '%s\n' "$OUT" | grep -v '^block #' | show
check "Вера слышит о записи, которой не писала" \
      "$(count "$OUT" "запись ключа узла $PARENT об узле $LEAF, которой нет на этом устройстве")" "1"
check "и понимает, почему лист не пишет" "$(count "$OUT" 'refused')" "1"

hr "Вера отрезает ключ родителя ключом деда по своей линии"
OUT="$(run vera revoke create --node $PARENT --replace --last-good tip --via "$VIA")"
printf '%s\n' "$OUT" | grep -E 'revocation block|replacement block|Published|внимание' | show
OUT="$(run vera concept add 'после отзыва вора' --via "$VIA")"; printf '%s\n' "$OUT" | grep -v '^block #' | show
check "лист снова пишет, предупреждения нет" "$(count "$OUT" 'Uploaded') $(count "$OUT" 'внимание')" "1 0"

hr "Вера и Дина сливаются: Дина отвечает и сама подтягивает отзывы Веры"
start dina
DINA="$(chain_of dina)"
bcx dina merge serve --via "$VIA" --once --timeout 30 >"$work/serve.log" 2>&1 &
serve_pid=$!
sleep 0.5
run vera merge run --peer "$DINA" --via "$VIA" --depth 1 --timeout 30 | tail -1 | show
wait "$serve_pid" || true; serve_pid=""
grep -E 'refreshed|merge block' "$work/serve.log" | show
check "отвечающий подтянул обе записи — вора и Веры" \
      "$(count "$(cat "$work/serve.log")" 'partner revocations refreshed: 2')" "1"
check "запись вора, отрезанная Верой, слиянию не мешает" \
      "$(count "$(cat "$work/serve.log")" 'merge block #')" "1"

# ── 4. Чужой узел ────────────────────────────────────────────────────────────
hr "Егор без сейфа; вор с его устройства заводит узел на свободном месте ключом родителя"
start egor
cp -a "$work/egor" "$work/thief-e"
run thief-e branch init $SIB | show
run thief-e block stub --leaf $SIB --via "$VIA" | show
OUT="$(run egor concept add 'после кражи' --via "$VIA")"; printf '%s\n' "$OUT" | grep -v '^block #' | show
check "Егор слышит об узле, которого не заводил" \
      "$(count "$OUT" "узел $SIB, рождённый ключом узла $PARENT, которого нет на этом устройстве")" "1"

hr "Егор отрезает ключ родителя ключом деда по своей линии"
run egor revoke create --node $PARENT --replace --last-good tip --via "$VIA" | grep -E 'Published' | show
check "чужого в цепи больше нет" "$(run egor keys check --via "$VIA")" "$CLEAN"

# ── 5. Корень ────────────────────────────────────────────────────────────────
hr "Глеб без сейфа; вор с его устройства пишет корнем"
start gleb
cp -a "$work/gleb" "$work/thief-g"
run thief-g revoke create --node 1 --via "$VIA" | grep -E 'Published' | show
OUT="$(run gleb concept add 'после кражи корня' --via "$VIA")"; printf '%s\n' "$OUT" | grep -v '^block #' | show
check "Глеб слышит, что отозвать корень некому" \
      "$(count "$OUT" 'украден ключ корня, а его отозвать некому')" "1"

hr "итог"
if [[ "$fail" == 0 ]]; then
    echo "   всё сошлось."
else
    echo "   ЕСТЬ РАСХОЖДЕНИЯ (см. выше)"; exit 1
fi
