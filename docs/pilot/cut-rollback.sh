#!/usr/bin/env bash
# ──────────────────────────────────────────────────────────────────────────────
# Откат цепи после отметки: что видят агрегатор, сама цепь и другие люди
# (sync.md §13.5, sync.md §13.6; blockchain.md §6.7, правило 13).
#
# Три вымышленных человека, круг 30 секунд вместо суток. Анна отмечается в двух
# кругах, а потом возвращает свою папку к состоянию до первой сводки и пишет на
# прежнем номере другой блок. Проверяется:
#   • отметка сама сохраняет путь, который проверила (у Бориса — без bc cut path);
#   • агрегатор отмечает развилку ветки и новую сводку Анны не берёт;
#   • отметка говорит «NOT checked in» и возвращает код 1;
#   • bc cut status и bc cut path предупреждают о сводке в круге, которой на
#     устройстве нет или на номере которой у устройства другой блок;
#   • прежние сводки Анны остаются листьями закрытых кругов, а в новом круге её
#     нет — отсутствие доказано.
#
# Самодостаточно: свой агрегатор, временная папка, уборка. На пилот не ходит.
# Запуск:   docs/pilot/cut-rollback.sh            (собери: cmake --build build)
#           P=30 G=4 PORT=19481 docs/pilot/cut-rollback.sh
# Годится как дымовой тест: в конце падает, если что-то не сошлось. ~2 минуты.
# ──────────────────────────────────────────────────────────────────────────────
set -uo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
BUILD="${BUILD:-$ROOT/build}"
BC="$BUILD/modules/cli/bc"
AGG="$BUILD/modules/aggregator/aggregator_server"
P="${P:-30}"; G="${G:-4}"; PORT="${PORT:-19481}"
VIA="http://localhost:$PORT"
[[ -x "$BC" && -x "$AGG" ]] || { echo "нет сборки: cmake --build build"; exit 2; }
work="$(mktemp -d)"
pids=()
cleanup() { for p in "${pids[@]:-}"; do [[ -n "$p" ]] && kill "$p" 2>/dev/null || true; done; rm -rf "$work"; }
trap cleanup EXIT
bcx() { local who="$1"; shift; "$BC" --data-dir "$work/$who" "$@"; }
run() { local who="$1"; shift; bcx "$who" "$@" 2>&1 || true; }
until_second() { while (( $(date +%s) < $1 )); do sleep 0.2; done; }
ind() { sed 's/^/    /'; }
bad=0
check() { if [[ "$2" == *"$3"* ]]; then echo "   ✓ $1"; else echo "   ✗ $1"; bad=$((bad + 1)); fi; }

"$AGG" --port "$PORT" --db "$work/agg" --cut-period "$P" --cut-grace "$G" --sync-interval 1 >"$work/agg.log" 2>&1 &
pids+=($!)
for _ in $(seq 1 40); do curl -sf -o /dev/null "$VIA/stats" && break || sleep 0.25; done

declare -A CID
for who in anna boris vera; do
    bcx "$who" identity create >/dev/null 2>&1
    bcx "$who" keypath publish --via "$VIA" >/dev/null 2>&1
    bcx "$who" block stub --via "$VIA" >/dev/null 2>&1
    CID[$who]="$(bcx "$who" identity show | sed -n 's/.*User ID: //p')"
done
A="${CID[anna]}"
cp -a "$work/anna" "$work/anna.before"           # сюда Анна потом вернётся

now=$(date +%s); until_second $(( (now / P + 1) * P + 1 ))
E1=$(( $(date +%s) / P ))
echo "── круг $E1: все трое отмечаются ──"
run anna block stub --via "$VIA" >/dev/null
for who in anna boris vera; do run "$who" cut join --via "$VIA" | grep '^round' | ind; done

until_second $(( (E1 + 1) * P + G + 1 ))
E2=$(( $(date +%s) / P ))
echo "── круг $E2: круг $E1 закрыт, все отмечаются снова ──"
for who in anna boris vera; do OUT="$(run "$who" cut join --via "$VIA")"; grep -E '^round|kept in' <<<"$OUT" | ind; done
check "отметка сохранила путь Бориса сама" "$(ls "$work/boris/cuts/$P/" 2>/dev/null)" "$E1.path"

until_second $(( (E2 + 1) * P + G + 1 ))
E3=$(( $(date +%s) / P ))
echo "── круг $E3: Анна возвращает цепь к состоянию до первой сводки ──"
mv "$work/anna" "$work/anna.real"
cp -a "$work/anna.before" "$work/anna"
OUT="$(run anna block stub --via "$VIA")"; grep -i 'fork' <<<"$OUT" | cut -c1-110 | ind
check "агрегатор отметил развилку ветки" "$(curl -s "$VIA/forks/$A")" '"rival"'
OUT="$(bcx anna cut join --via "$VIA" 2>&1)"; code=$?
grep '^round' <<<"$OUT" | ind
check "отметка говорит, что агрегатор сводку не взял" "$OUT" "NOT checked in"
check "и возвращает код 1" "code=$code" "code=1"
OUT="$(run anna cut status --via "$VIA")"; grep '⚠' <<<"$OUT" | ind
check "статус: в круге $E2 лежит сводка, которой на устройстве нет" "$OUT" "does not hold that summary"
OUT="$(run anna cut path --via "$VIA" --epoch "$E1")"; grep '⚠' <<<"$OUT" | ind
check "путь: на номере сводки круга $E1 у устройства другой блок" "$OUT" "ANOTHER block"
check "круг $E1 по-прежнему держит прежнюю сводку Анны" "$(run vera cut verify --chain "$A" --via "$VIA" --epoch "$E1")" "is in the round"
check "круг $E2 тоже" "$(run vera cut verify --chain "$A" --via "$VIA" --epoch "$E2")" "is in the round"
for who in boris vera; do run "$who" cut join --via "$VIA" | grep '^round' | ind; done

until_second $(( (E3 + 1) * P + G + 1 ))
echo "── круг $E3 закрыт ──"
check "в круге $E3 две цепи" "$(curl -s "$VIA/cut/$P/$E3")" '"count":2'
check "Анны в нём нет, отсутствие доказано" "$(run vera cut verify --chain "$A" --via "$VIA" --epoch "$E3")" "the proof of absence checks"

echo
if (( bad == 0 )); then echo "всё сошлось."; else echo "не сошлось: $bad"; exit 1; fi
