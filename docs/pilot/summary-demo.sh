#!/usr/bin/env bash
# ─────────────────────────────────────────────────────────────────────────────
# Демо сводки человека: общий хеш всех веток одним блоком (blockchain.md §5.6,
# blockchain.md §6.8; задание 3 серии «отсечка», docs/tasks/cut-c-summary.md).
#
# Показывает вживую:
#   • сводку над тремя своими ветками — по умолчанию, «фирмы» (узел 5) и ещё
#     одной: корень и число веток (с ветками предков — в них блоки рождения);
#   • проверку: ведомость (список веток) даёт корень, блоки на устройстве — её
#     блоки; новый блок в одной ветке — и проверка называет эту ветку;
#   • доказательство «ветка такая-то входит в сводку» для каждой ветки и отказ
#     подделанному;
#   • сводку перед слиянием: она встаёт перед половиной, если с прошлой сводки
#     сдвинулась другая ветка, а без перемен — нет; --no-summary её отключает;
#     то же в ручном слиянии (merge prepare);
#   • агрегатор принимает блок сводки и отдаёт его, как любой блок.
#
# Самодостаточно: свой агрегатор на отдельном порту, временная папка, уборка.
#
# Запуск:   docs/pilot/summary-demo.sh            (собери проект: cmake --build build)
#           PORT=19400 docs/pilot/summary-demo.sh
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
PORT="${PORT:-19390}"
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
run() { local who="$1"; shift; bcx "$who" "$@" 2>&1 || true; }
count() { printf '%s\n' "$1" | grep -c -- "$2" || true; }
field() { sed -n "s/^$1: *//p"; }
# Вид последних N блоков ветки: «сводка», «слияние», «заглушка».
kinds() { bcx "$1" list "${@:3}" | tail -n "$2" | sed -E 's/^#[0-9]+ +\[([^] :]*).*/\1/' | tr '\n' ' '; }

fail=0
check() { # описание, факт, ожидание
    if [[ "$2" == "$3" ]]; then printf '   ✓ %s\n' "$1"
    else printf '   ✗ %s: получили «%s», ждали «%s»\n' "$1" "$2" "$3"; fail=1; fi
}

LEAF=2147483647      # ветка по умолчанию
FIRM=5               # ветка высокого узла: «фирма»
SIDE=2147483648      # соседний лист

# ── Агрегатор ────────────────────────────────────────────────────────────────
hr "агрегатор на $VIA"
"$AGG" --port "$PORT" --db "$work/agg" >"$work/agg.log" 2>&1 &
agg_pid=$!
for _ in $(seq 1 40); do
    curl -sf -o /dev/null "$VIA/stats" && break || sleep 0.25
done
say "поднят (pid $agg_pid)"

start() { # личность, путь ключа и первый блок ветки на агрегаторе
    local who="$1"
    bcx "$who" identity create >/dev/null 2>&1
    bcx "$who" keypath publish --via "$VIA" >/dev/null 2>&1
    bcx "$who" block stub --via "$VIA" >/dev/null 2>&1
}
branch() { # ещё одна ветка с блоком на агрегаторе
    bcx "$1" branch init "$2" >/dev/null 2>&1
    bcx "$1" block stub --leaf "$2" --via "$VIA" >/dev/null 2>&1
}

# ── 1. Сводка над тремя ветками ──────────────────────────────────────────────
hr "Анна: три ветки — своя, «фирмы» (узел $FIRM) и соседняя"
start anna
branch anna $FIRM
branch anna $SIDE
OUT="$(run anna summary write --via "$VIA")"; printf '%s\n' "$OUT" | show
BRANCHES="$(printf '%s\n' "$OUT" | sed -n 's/.*branches: //p')"
say "веток $BRANCHES: три свои и ветки предков — в них блоки рождения узлов"
SHOW="$(run anna summary show --check)"
printf '%s\n' "$SHOW" | grep -E "^summary|^root|this branch|$FIRM |$SIDE|checks|moved" | show
check "ведомость сходится с корнем и блоками на устройстве" \
      "$(count "$SHOW" 'the list checks')" "1"
check "ни одна ветка не ушла вперёд" "$(count "$SHOW" 'no branch moved on')" "1"

hr "каждая ветка входит в сводку"
nodes="$(bcx anna summary show | awk '/^  [0-9]/{print $1}')"
yes=0
for n in $nodes; do
    P="$(bcx anna summary prove --node "$n" 2>/dev/null)"
    if bcx anna summary verify --summary "$(field summary <<<"$P")" \
                              --proof "$(field proof <<<"$P")" 2>/dev/null | grep -q '^входит'; then
        yes=$((yes + 1))
    fi
done
say "подтверждено веток: $yes из $(wc -w <<<"$nodes")"
check "каждая ветка подтверждается" "$yes" "$BRANCHES"
P="$(bcx anna summary prove --node $FIRM 2>/dev/null)"
SUM="$(field summary <<<"$P")"; PROOF="$(field proof <<<"$P")"
run anna summary verify --summary "$SUM" --proof "$PROOF" | grep '^входит' | show
# Подделка: последний байт отпечатка вершины ветки (начало доказательства) — другой.
FORGED="${PROOF:0:20}$([[ "${PROOF:20:1}" == "0" ]] && echo 1 || echo 0)${PROOF:21}"
OUT="$(run anna summary verify --summary "$SUM" --proof "$FORGED")"; printf '%s\n' "$OUT" | show
check "подделанное доказательство не сходится" "$(count "$OUT" '^не сходится')" "1"

hr "агрегатор отдаёт блок сводки"
ANNA="$(chain_of anna)"
IDX="$(bcx anna summary show | sed -n 's/^summary #\([0-9]*\).*/\1/p')"
GOT="$(curl -s "$VIA/blocks/$ANNA/$LEAF/$IDX" | od -An -tx1 | tr -d ' \n')"
WANT="$(bcx anna summary prove --node $FIRM 2>/dev/null | field summary)"
check "блок сводки лежит на агрегаторе тем же" "$([[ "$GOT" == "$WANT" ]] && echo да || echo нет)" "да"

hr "новый блок в ветке «фирмы» — проверка называет её"
bcx anna block stub --leaf $FIRM --via "$VIA" >/dev/null 2>&1
SHOW="$(run anna summary show --check)"
printf '%s\n' "$SHOW" | grep -E "moved" | show
check "ушедшая ветка названа" "$(count "$SHOW" "branch $FIRM: moved on from #0 to #1")" "1"

# ── 2. Сводка перед слиянием ─────────────────────────────────────────────────
hr "слияние Анны и Бориса: у Анны сдвинулась ветка «фирмы»"
start boris
BORIS="$(chain_of boris)"
merge() { # инициатор, ответчик, флаги инициатора
    local a="$1" b="$2"; shift 2
    bcx "$b" merge serve --via "$VIA" --once --timeout 20 >"$work/serve_$b.log" 2>&1 &
    serve_pid=$!
    sleep 0.5
    bcx "$a" merge run --peer "$(chain_of "$b")" --via "$VIA" --timeout 20 "$@" \
        >"$work/run_$a.log" 2>&1 || true
    wait "$serve_pid" 2>/dev/null || true
    serve_pid=""
}
merge anna boris
grep -E "Summary #|merge block" "$work/run_anna.log" | show
check "у Анны перед половиной встала сводка" "$(kinds anna 2)" "сводка слияние "
check "у Бориса тоже: сводки не было, а ветки предков есть" "$(kinds boris 2)" "сводка слияние "
check "слияние состоялось" "$(count "$(cat "$work/run_anna.log")" 'merge block #')" "1"

hr "второе слияние без перемен в других ветках — без новой сводки"
merge anna boris
check "у Анны — только половина" "$(kinds anna 2)" "слияние слияние "
check "у Бориса — только ответ" "$(kinds boris 2)" "слияние слияние "

hr "соседняя ветка сдвинулась, но слияние с --no-summary"
bcx anna block stub --leaf $SIDE --via "$VIA" >/dev/null 2>&1
merge anna boris --no-summary
check "сводки перед половиной нет" "$(kinds anna 2)" "слияние слияние "
check "слияние состоялось" "$(count "$(cat "$work/run_anna.log")" 'merge block #')" "1"
SHOW="$(run anna summary show --check)"
check "проверка видит сдвиг соседней ветки" "$(count "$SHOW" "branch $SIDE: moved on")" "1"

# ── 3. Ручное слияние ────────────────────────────────────────────────────────
hr "ручное слияние: сводку пишет merge prepare — до вершины, которую берёт партнёр"
bcx anna block stub --leaf $FIRM >/dev/null 2>&1
start vera
AP="$(bcx anna merge prepare 2>"$work/prepare_anna.log")"
VP="$(bcx vera merge prepare 2>"$work/prepare_vera.log")"
grep -E "Summary #" "$work/prepare_anna.log" | show
HALF="$(bcx anna merge create --peer-tip "$(field tip <<<"$VP")" \
            --peer-snapshot "$(field snapshot <<<"$VP")" 2>/dev/null | field half)"
ANS="$(bcx vera merge answer --peer-tip "$(field tip <<<"$AP")" \
           --peer-snapshot "$(field snapshot <<<"$AP")" --half "$HALF" 2>/dev/null | field answer)"
OUT="$(run anna merge finalize --answer "$ANS")"; printf '%s\n' "$OUT" | grep -E 'merge block|complete' | show
check "у Анны перед половиной — сводка" "$(kinds anna 2)" "сводка слияние "
check "ручное слияние состоялось" "$(count "$OUT" 'Merge complete')" "1"
check "свои ветки Анны проверяются" "$(bcx anna summary show --check >/dev/null 2>&1 && echo да || echo нет)" "да"

hr "итог"
if [[ "$fail" == 0 ]]; then
    echo "   всё сошлось."
else
    echo "   ЕСТЬ РАСХОЖДЕНИЯ (см. выше)"; exit 1
fi
