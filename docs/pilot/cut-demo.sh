#!/usr/bin/env bash
# ─────────────────────────────────────────────────────────────────────────────
# Демо отсечки: общепланетарный хеш круга (sync.md §13; задание 4 серии
# «отсечка», docs/tasks/cut-d-cut-tree.md).
#
# Круг — период времени, здесь 20 секунд вместо суток. Каждый, кто в окне круга
# написал сводку (общий хеш всех своих веток, blockchain.md §5.6), — лист дерева
# круга. Корень дерева — общепланетарный хеш круга: в нём точное число вошедших
# цепей. Агрегатор строит дерево и ничего не подписывает; путь от своей сводки
# до корня каждый проверяет сам.
#
# Показывает вживую, по шагам задания:
#   1. пятеро отмечаются (bc cut join), шестой нет;
#   2. после закрытия круга bc cut status показывает корень и число 5;
#   3. каждый из пяти берёт свой путь, и он сходится; у шестого — доказательство
#      отсутствия;
#   4. повторный bc cut join в том же круге сводку не пишет; вторая сводка,
#      написанная вручную, лист не меняет;
#   5. второй агрегатор-сосед после синхронизации показывает тот же корень;
#   6. в следующем круге сводки пятерых подтверждают прошлый круг (seen_cut) —
#      после выборочной проверки его корня; подтверждает и Егор, которого в
#      круге не было, а Фёдор с --samples 0 — нет;
#   7. вор с украденным ключом ветки пишет сводку после того, как предок назвал
#      линию хозяина: в круг она не входит;
#   8. выборочная проверка (bc cut audit) честного круга проходит и называет
#      границу; по второму кругу таблица признания показывает подтверждения
#      первого с тем же корнем (sync.md §13.7, sync.md §13.8);
#   9. сквозное доказательство (sync.md §13.9): Анна доказывает свой блок до
#      корня круга, Борис проверяет его по корню из своего сохранённого пути,
#      Егор — доказательство, собранное агрегатором; изменённый файл не проходит.
#
# Самодостаточно: два агрегатора на своих портах, временная папка, уборка.
#
# Запуск:   docs/pilot/cut-demo.sh            (собери проект: cmake --build build)
#           PORT=19400 docs/pilot/cut-demo.sh  (второй агрегатор — PORT+1)
#
# Годится и как дымовой тест: в конце проверяет исходы и падает при расхождении.
# ─────────────────────────────────────────────────────────────────────────────
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BUILD="${BUILD:-$here/../../build}"
BUILD="$(cd "$BUILD" && pwd)"          # сцены заходят в свою папку: путь — абсолютный
BC="$BUILD/modules/cli/bc"
AGG="$BUILD/modules/aggregator/aggregator_server"
for bin in "$BC" "$AGG"; do
    [[ -x "$bin" ]] || { echo "не найден $bin — соберите: cmake --build \"$BUILD\"" >&2; exit 1; }
done
PORT="${PORT:-19400}"
VIA="http://localhost:$PORT"
VIA2="http://localhost:$((PORT + 1))"
P=20        # длина круга, секунды
G=5         # отсрочка на доставку после окна

work="$(mktemp -d)"
agg_pid=""
agg2_pid=""
cleanup() {
    [[ -n "$agg2_pid" ]] && kill "$agg2_pid" 2>/dev/null || true
    [[ -n "$agg_pid" ]] && kill "$agg_pid" 2>/dev/null || true
    rm -rf "$work"
}
trap cleanup EXIT

hr()  { printf '\n\033[1m── %s ──\033[0m\n' "$1"; }
say() { printf '   %s\n' "$*"; }
show() { sed -e '/^Generating/d' -e '/^Data:/d' -e '/^Uploaded/d' -e "s|$work/||g" -e 's/^/   /'; }

bcx() { local who="$1"; shift; "$BC" --data-dir "$work/$who" "$@"; }
chain_of() { bcx "$1" identity show | sed -n 's/.*User ID: //p'; }
run() { local who="$1"; shift; bcx "$who" "$@" 2>&1 || true; }
count() { printf '%s\n' "$1" | grep -c -- "$2" || true; }
json_field() { sed -n "s/.*\"$1\":\"\\{0,1\\}\\([^\",}]*\\).*/\\1/p" | head -1; }

fail=0
check() { # описание, факт, ожидание
    if [[ "$2" == "$3" ]]; then printf '   ✓ %s\n' "$1"
    else printf '   ✗ %s: получили «%s», ждали «%s»\n' "$1" "$2" "$3"; fail=1; fi
}

LEAF=2147483647

# Подождать до секунды `t` по часам этой машины.
until_second() { local t="$1"; while (( $(date +%s) < t )); do sleep 0.2; done; }

# ── Агрегаторы ───────────────────────────────────────────────────────────────
hr "два агрегатора: круг $P с, отсрочка $G с; второй берёт блоки у первого"
"$AGG" --port "$PORT" --db "$work/agg" --cut-period $P --cut-grace $G --sync-interval 1 \
    >"$work/agg.log" 2>&1 &
agg_pid=$!
"$AGG" --port "$((PORT + 1))" --db "$work/agg2" --cut-period $P --cut-grace $G --sync-interval 1 \
    --peer "$VIA" >"$work/agg2.log" 2>&1 &
agg2_pid=$!
for u in "$VIA" "$VIA2"; do
    for _ in $(seq 1 40); do curl -sf -o /dev/null "$u/stats" && break || sleep 0.25; done
done
say "подняты: $VIA и $VIA2"

people=(anna boris vera gleb dina)
start() {
    bcx "$1" identity create >/dev/null 2>&1
    bcx "$1" keypath publish --via "$VIA" >/dev/null 2>&1
    bcx "$1" block stub --via "$VIA" >/dev/null 2>&1
}
for who in "${people[@]}" egor zhenya fedor; do start "$who"; done
EGOR="$(chain_of egor)"
ZHENYA="$(chain_of zhenya)"

# Отмечаться — в начале круга, чтобы успеть до конца окна.
now=$(date +%s)
if (( now % P > P / 2 - 3 )); then until_second $(( (now / P + 1) * P + 1 )); fi
E=$(( $(date +%s) / P ))
say "круг $E: окно $((E * P))…$((E * P + P)) по часам UNIX"

# ── 1. Пятеро отмечаются, шестой нет ─────────────────────────────────────────
hr "1. пятеро отмечаются в круге $E, Егор — нет"
for who in "${people[@]}"; do printf '%s: %s\n' "$who" "$(run "$who" cut join --via "$VIA" | grep -E '^round')" | show; done

# ── 4. Повтор и вторая сводка ────────────────────────────────────────────────
hr "4. повторный join сводку не пишет; вторая сводка лист не меняет"
OUT="$(run anna cut join --via "$VIA")"; printf '%s\n' "$OUT" | show
check "повторный join в том же круге ничего не пишет" "$(count "$OUT" 'nothing written')" "1"
FIRST_B="$(bcx boris list | grep -c 'сводка' || true)"
BORIS_FIRST="$(bcx boris list | grep 'сводка' | head -1 | sed -E 's/^#([0-9]+).*/\1/')"
bcx boris summary write --via "$VIA" 2>/dev/null | head -1 | show
check "у Бориса теперь две сводки в круге" "$(bcx boris list | grep -c 'сводка' || true)" "$((FIRST_B + 1))"

# ── 7. Вор ───────────────────────────────────────────────────────────────────
hr "7. вор с ключом ветки Жени пишет сводку после того, как предок назвал линию"
cp -a "$work/zhenya" "$work/thief"
run zhenya revoke create --node $LEAF --replace --last-good tip --via "$VIA" | grep -E 'Published' | show
OUT="$(run thief cut join --via "$VIA")"; printf '%s\n' "$OUT" | grep -vE '^\s*$' | head -3 | show

# ── 2. Закрытие ──────────────────────────────────────────────────────────────
hr "2. круг $E закрывается в $(( (E + 1) * P + G )) — ждём"
until_second $(( (E + 1) * P + G + 1 ))
STATUS="$(run anna cut status --via "$VIA")"; printf '%s\n' "$STATUS" | show
ROUND="$(curl -s "$VIA/cut/$P/$E")"
ROOT="$(json_field root <<<"$ROUND")"
check "в корне круга — пять цепей" "$(json_field count <<<"$ROUND")" "5"
check "Анна видит себя в круге, путь сходится" "$(count "$STATUS" 'me: in the round — my path checks')" "1"

# ── 3. Пути ──────────────────────────────────────────────────────────────────
hr "3. каждый берёт свой путь до корня и проверяет его"
yes=0
for who in "${people[@]}"; do
    OUT="$(run "$who" cut path --via "$VIA")"
    if [[ "$(count "$OUT" 'it checks; kept in')" == "1" ]]; then yes=$((yes + 1)); fi
    printf '%s: %s\n' "$who" "$(grep -E '^my path' <<<"$OUT")" | show
done
check "пути пятерых сходятся и сохранены" "$yes" "5"
check "путь лежит в cuts/$P/$E.path" "$([[ -s "$work/anna/cuts/$P/$E.path" ]] && echo да || echo нет)" "да"
OUT="$(run egor cut path --via "$VIA")"; printf '%s\n' "$OUT" | tail -1 | show
check "Егора в круге нет — и это доказано" "$(count "$OUT" 'the proof of absence checks')" "1"
OUT="$(run boris cut path --via "$VIA")"
check "лист Бориса — его первая сводка, не вторая" \
      "$(sed -n 's/^my leaf: summary #\([0-9]*\).*/\1/p' <<<"$OUT")" "$BORIS_FIRST"
OUT="$(run anna cut verify --chain "$ZHENYA" --via "$VIA")"; printf '%s\n' "$OUT" | tail -1 | show
check "сводка вора в круг не вошла" "$(count "$OUT" 'is not in round')" "1"

# ── 9. Сквозное доказательство ───────────────────────────────────────────────
hr "9. Анна доказывает свой первый блок до корня круга $E; Борис и Егор проверяют"
ANNA="$(chain_of anna)"
ANNA_FIRST="$(bcx anna list | head -1 | sed -n 's/.*hash:\([0-9a-f]*\).*/\1/p')"
OUT="$(cd "$work" && run anna proof make --block "$ANNA_FIRST" -o anna.proof)"; printf '%s\n' "$OUT" | show
OUT="$(cd "$work" && run boris proof verify anna.proof)"; printf '%s\n' "$OUT" | sed -n '2,5p' | show
check "Борис проверил по корню из своего пути" "$(count "$OUT" 'from my own kept path of that round')" "1"
check "доказательство сходится, подписи проверены" \
      "$(count "$OUT" 'checked by the key path in the proof')" "2"
OUT="$(cd "$work" && run egor proof fetch --chain "$ANNA" --node $LEAF --index 0 --via "$VIA" -o fetched.proof)"
OUT="$(cd "$work" && run egor proof verify fetched.proof --via "$VIA")"
check "Егор — без цепи Анны и дерева круга — проверил доказательство от агрегатора" \
      "$(count "$OUT" '^it checks')" "1"
python3 - "$work/anna.proof" "$work/broken.proof" <<'PY'
import sys
b = bytearray(open(sys.argv[1], 'rb').read())
b[60] ^= 1
open(sys.argv[2], 'wb').write(b)
PY
OUT="$(cd "$work" && run boris proof verify broken.proof)"; printf '%s\n' "$OUT" | tail -1 | show
check "изменённый файл не проходит" "$(count "$OUT" 'does NOT check')" "1"

# ── 5. Сосед ─────────────────────────────────────────────────────────────────
hr "5. второй агрегатор — тот же корень"
same=""
for _ in $(seq 1 40); do
    R2="$(curl -s "$VIA2/cut/$P/$E")"
    if grep -q '"same":true' <<<"$R2"; then same=1; break; fi
    sleep 0.5
done
say "у второго: корень $(json_field root <<<"$R2" | cut -c1-16)…, цепей $(json_field count <<<"$R2")"
check "корень у соседа тот же" "$(json_field root <<<"$R2")" "$ROOT"
check "сосед сверился с первым: same" "${same:-0}" "1"
run anna cut status --via "$VIA2" | grep -E 'peer' | show

# ── 8. Выборочная проверка ───────────────────────────────────────────────────
hr "8. выборочная проверка круга $E: 60 случайных мест, каждое — подписанная сводка с путём"
OUT="$(run vera cut audit --via "$VIA" --samples 60 --history)"
printf '%s\n' "$OUT" | grep -E '^sample|^with probability|^chains with' | show
check "выборка честного круга проходит" "$(count "$OUT" 'sample: 60 of 60 place(s) checked')" "1"
check "и называет границу" "$(count "$OUT" 'with probability 95 %, at most')" "1"
STATUS="$(run vera cut status --via "$VIA")"
check "bc cut status помнит выборку" "$(count "$STATUS" 'my sample of the round: 60 place(s), all checked')" "1"

# ── 6. Подтверждение ─────────────────────────────────────────────────────────
hr "6. в круге $((E + 1)) пятеро отмечаются снова — и подтверждают круг $E"
confirmed=0
for who in "${people[@]}"; do
    OUT="$(run "$who" cut join --via "$VIA")"
    printf '%s\n' "$OUT" | grep -E 'confirms' | show
    if [[ "$(count "$OUT" "confirms round $E: root ${ROOT:0:16}")" == "1" ]]; then confirmed=$((confirmed + 1)); fi
done
check "сводки пятерых подтверждают прошлый круг" "$confirmed" "5"
OUT="$(run egor cut join --via "$VIA")"
check "Егор, которого в круге не было, тоже подтверждает: выборка прошла" \
      "$(count "$OUT" "confirms round $E: root ${ROOT:0:16}")" "1"
OUT="$(run fedor cut join --via "$VIA" --samples 0)"
check "Фёдор без выборки (--samples 0) ничего не подтверждает" \
      "$(count "$OUT" 'confirms no round: the sample is off')" "1"

hr "8. круг $((E + 1)) закрывается в $(( (E + 2) * P + G )) — признание круга $E"
until_second $(( (E + 2) * P + G + 1 ))
OUT="$(run anna cut audit --via "$VIA" --samples 60 --epoch $((E + 1)))"
printf '%s\n' "$OUT" | grep -E '^sample|^what|^  (round|an earlier|no conf|something)' | show
SAME="$(sed -n "s/^  round $E with the root I see: *\([0-9]*\).*/\1/p" <<<"$OUT")"
NONE="$(sed -n 's/^  no confirmation: *\([0-9]*\).*/\1/p' <<<"$OUT")"
check "выборка второго круга проходит" "$(count "$OUT" 'sample: 60 of 60 place(s) checked')" "1"
check "подтверждений первого круга с тем же корнем — все, кроме Фёдора" "$((SAME + NONE))" "60"
check "подтверждения есть" "$([[ "${SAME:-0}" -gt 0 ]] && echo да || echo нет)" "да"
check "с другим корнем — ни одного" "$(sed -n "s/^  round $E with ANOTHER root: *\([0-9]*\).*/\1/p" <<<"$OUT")" "0"

hr "итог"
if [[ "$fail" == 0 ]]; then
    echo "   всё сошлось."
else
    echo "   ЕСТЬ РАСХОЖДЕНИЯ (см. выше)"; exit 1
fi
