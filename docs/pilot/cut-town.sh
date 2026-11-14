#!/usr/bin/env bash
# ─────────────────────────────────────────────────────────────────────────────
# Городок отсечки: несколько кругов с вымышленными людьми — то, что показали бы
# несколько суток пилота, за пару минут (sync.md §13; серия «отсечка»).
#
# Круг здесь — 40 секунд вместо суток. В каждом круге люди:
#   • иногда пишут в свою вторую ветку («фирма», узел 5);
#   • сливаются попарно через агрегатор — перед половиной встаёт сводка, если
#     у человека сдвинулась другая ветка (blockchain.md §6.8);
#   • большинство отмечается (bc cut join), один — никогда.
# После закрытия круга:
#   • число в корне равно числу тех, у кого в окне была сводка — от join или
#     от слияния; второй агрегатор показывает тот же корень;
#   • у каждого, кто в круге, путь сходится, у остальных доказано отсутствие;
#   • выборка (bc cut audit) проходит; со второго круга видно, что подтверждают
#     сводки выборки;
#   • случайные люди доказывают свои блоки до корня, другие проверяют.
#
# Самодостаточно: два агрегатора на своих портах, временная папка, уборка.
#
# Запуск:   docs/pilot/cut-town.sh                       (собери: cmake --build build)
#           POP=16 ROUNDS=4 SEED=3 PORT=19440 docs/pilot/cut-town.sh
#
# Годится и как дымовой тест: в конце проверяет исходы и падает при расхождении.
# ─────────────────────────────────────────────────────────────────────────────
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BUILD="${BUILD:-$here/../../build}"
BUILD="$(cd "$BUILD" && pwd)"
BC="$BUILD/modules/cli/bc"
AGG="$BUILD/modules/aggregator/aggregator_server"
for bin in "$BC" "$AGG"; do
    [[ -x "$bin" ]] || { echo "не найден $bin — соберите: cmake --build \"$BUILD\"" >&2; exit 1; }
done
POP="${POP:-12}"          # сколько людей (до 20)
ROUNDS="${ROUNDS:-3}"     # сколько кругов
P="${P:-40}"              # длина круга, секунды
G="${G:-5}"               # отсрочка после окна
SEED="${SEED:-7}"
PORT="${PORT:-19430}"
VIA="http://localhost:$PORT"
VIA2="http://localhost:$((PORT + 1))"
FIRM=5

work="$(mktemp -d)"
pids=()
cleanup() {
    for p in "${pids[@]:-}"; do [[ -n "$p" ]] && kill "$p" 2>/dev/null || true; done
    rm -rf "$work"
}
trap cleanup EXIT

hr()  { printf '\n\033[1m── %s ──\033[0m\n' "$1"; }
say() { printf '   %s\n' "$*"; }
bcx() { local who="$1"; shift; "$BC" --data-dir "$work/$who" "$@"; }
run() { local who="$1"; shift; bcx "$who" "$@" 2>&1 || true; }
count() { printf '%s\n' "$1" | grep -c -- "$2" || true; }
json_field() { sed -n "s/.*\"$1\":\"\\{0,1\\}\\([^\",}]*\\).*/\\1/p" | head -1; }
until_second() { while (( $(date +%s) < $1 )); do sleep 0.2; done; }

fail=0
check() { # описание, факт, ожидание
    if [[ "$2" == "$3" ]]; then printf '   ✓ %s\n' "$1"
    else printf '   ✗ %s: получили «%s», ждали «%s»\n' "$1" "$2" "$3"; fail=1; fi
}

# Случайность, воспроизводимая по SEED (как в sim-year.sh): один генератор
# через общий дескриптор — подоболочка читает строку, и поток сдвигается для всех.
exec {RND_FD}< <(x=$SEED; while :; do x=$(( (x*1103515245 + 12345) % 2147483648 )); echo $(( x >> 8 )); done)
rnd() { local x; read -r x <&"$RND_FD"; echo $(( x % $1 )); }

NAMES=(anna boris vera gleb dina egor zhanna zakhar ira kirill lena misha nina oleg petr rita sasha tanya uliana fedor)
(( POP >= 4 && POP <= ${#NAMES[@]} )) || { echo "POP — от 4 до ${#NAMES[@]}" >&2; exit 1; }
people=("${NAMES[@]:0:$POP}")
LONER="${people[$((POP - 1))]}"     # этот никогда не отмечается

# ── Агрегаторы и люди ────────────────────────────────────────────────────────
hr "два агрегатора: круг $P с, отсрочка $G с; $POP человек, $ROUNDS круга, SEED=$SEED"
"$AGG" --port "$PORT" --db "$work/agg" --cut-period "$P" --cut-grace "$G" --sync-interval 1 \
    >"$work/agg.log" 2>&1 &
pids+=($!)
"$AGG" --port "$((PORT + 1))" --db "$work/agg2" --cut-period "$P" --cut-grace "$G" --sync-interval 1 \
    --peer "$VIA" >"$work/agg2.log" 2>&1 &
pids+=($!)
for u in "$VIA" "$VIA2"; do
    for _ in $(seq 1 40); do curl -sf -o /dev/null "$u/stats" && break || sleep 0.25; done
done

declare -A CID FIRM_OF
for who in "${people[@]}"; do
    bcx "$who" identity create >/dev/null 2>&1
    bcx "$who" keypath publish --via "$VIA" >/dev/null 2>&1
    bcx "$who" block stub --via "$VIA" >/dev/null 2>&1
    CID[$who]="$(bcx "$who" identity show | sed -n 's/.*User ID: //p')"
    if (( $(rnd 2) == 0 )); then             # половина — с «фирмой»
        bcx "$who" branch init $FIRM >/dev/null 2>&1
        bcx "$who" block stub --leaf $FIRM --via "$VIA" >/dev/null 2>&1
        FIRM_OF[$who]=1
    fi
done
say "люди: ${people[*]}; с «фирмой»: ${!FIRM_OF[*]}; не отмечается: $LONER"

merge_pair() {  # инициатор, ответчик → 0, если слияние прошло
    local a="$1" b="$2"
    bcx "$b" merge serve --via "$VIA" --once --timeout 20 >"$work/serve_$b.log" 2>&1 &
    local sp=$!
    sleep 0.4
    bcx "$a" merge run --peer "${CID[$b]}" --via "$VIA" --timeout 20 >"$work/run_$a.log" 2>&1 || true
    wait "$sp" 2>/dev/null || true
    grep -q 'merge block #' "$work/run_$a.log"
}

total_merges=0 ok_merges=0 merge_summaries=0 total_proofs=0 ok_proofs=0
confirm_rows=()

# ── Круги ────────────────────────────────────────────────────────────────────
for ((r = 1; r <= ROUNDS; r++)); do
    now=$(date +%s)
    (( now % P > 2 )) && until_second $(( (now / P + 1) * P + 1 ))
    E=$(( $(date +%s) / P ))
    hr "круг $r из $ROUNDS — номер $E"
    declare -A IN=()

    # Вторые ветки сдвигаются — перед слиянием встанет сводка.
    for who in "${!FIRM_OF[@]}"; do
        (( $(rnd 2) == 0 )) && bcx "$who" block stub --leaf $FIRM --via "$VIA" >/dev/null 2>&1
    done
    # Слияния: случайные пары.
    merges=$(( POP / 2 )); done_m=0
    for ((m = 0; m < merges; m++)); do
        a="${people[$(rnd $POP)]}"; b="${people[$(rnd $POP)]}"
        [[ "$a" == "$b" ]] && continue
        total_merges=$((total_merges + 1))
        if merge_pair "$a" "$b"; then ok_merges=$((ok_merges + 1)); done_m=$((done_m + 1)); fi
        for side in "run_$a" "serve_$b"; do
            if grep -q 'written before the merge' "$work/$side.log"; then
                merge_summaries=$((merge_summaries + 1))
                IN[${side#*_}]=1               # сводка в окне — лист круга
            fi
        done
    done
    say "слияний: $done_m прошло"
    # Отметки: большинство, кроме одиночки.
    joined=0
    for who in "${people[@]}"; do
        [[ "$who" == "$LONER" ]] && continue
        (( $(rnd 4) == 0 )) && continue
        OUT="$(run "$who" cut join --via "$VIA")"
        if grep -qE '^round [0-9]+: checked in' <<<"$OUT"; then IN[$who]=1; joined=$((joined + 1)); fi
    done
    say "отметились join: $joined; со сводкой в окне всего: ${#IN[@]}"

    until_second $(( (E + 1) * P + G + 1 ))
    ROUND="$(curl -s "$VIA/cut/$P/$E")"
    ROOT="$(json_field root <<<"$ROUND")"
    check "в корне — все, у кого была сводка в окне" "$(json_field count <<<"$ROUND")" "${#IN[@]}"

    # Пути и отсутствие у каждого.
    paths_ok=0 absent_ok=0
    for who in "${people[@]}"; do
        OUT="$(run "$who" cut path --via "$VIA" --epoch "$E")"
        if [[ -n "${IN[$who]:-}" ]]; then
            [[ "$(count "$OUT" 'it checks; kept in')" == "1" ]] && paths_ok=$((paths_ok + 1))
        else
            [[ "$(count "$OUT" 'the proof of absence checks')" == "1" ]] && absent_ok=$((absent_ok + 1))
        fi
    done
    check "пути сходятся у всех в круге" "$paths_ok" "${#IN[@]}"
    check "у остальных доказано отсутствие" "$absent_ok" "$(( POP - ${#IN[@]} ))"

    # Выборка и признание.
    auditor="${people[$(rnd $POP)]}"
    OUT="$(run "$auditor" cut audit --via "$VIA" --samples 40 --epoch "$E")"
    if (( ${#IN[@]} > 0 )); then
        check "выборка круга проходит ($auditor)" "$(count "$OUT" 'sample: 40 of 40 place(s) checked')" "1"
    fi
    if (( r > 1 )); then
        same="$(sed -n "s/^  round $((E - 1)) with the root I see: *\([0-9]*\).*/\1/p" <<<"$OUT")"
        other="$(sed -n "s/^  round $((E - 1)) with ANOTHER root: *\([0-9]*\).*/\1/p" <<<"$OUT")"
        none="$(sed -n 's/^  no confirmation: *\([0-9]*\).*/\1/p' <<<"$OUT")"
        confirm_rows+=("круг $r: подтверждают прошлый тем же корнем ${same:-0} из 40 проб, другим ${other:-0}, без подтверждения ${none:-0}")
        check "никто не подтверждает прошлый круг другим корнем" "${other:-?}" "0"
    fi

    # Сосед.
    same_peer=""
    for _ in $(seq 1 30); do
        R2="$(curl -s "$VIA2/cut/$P/$E")"
        grep -q '"same":true' <<<"$R2" && { same_peer=1; break; }
        sleep 0.5
    done
    check "второй агрегатор — тот же корень" "$(json_field root <<<"$R2")" "$ROOT"
    check "второй агрегатор сверился с первым" "${same_peer:-0}" "1"

    # Доказательства: двое случайных из круга доказывают свой первый блок.
    in_list=("${!IN[@]}")
    for ((k = 0; k < 2 && ${#in_list[@]} > 0; k++)); do
        owner="${in_list[$(rnd ${#in_list[@]})]}"
        checker="${people[$(rnd $POP)]}"
        first="$(bcx "$owner" list | head -1 | sed -n 's/.*hash:\([0-9a-f]*\).*/\1/p')"
        total_proofs=$((total_proofs + 1))
        OUT="$(cd "$work" && run "$owner" proof make --block "$first" --epoch "$E" -o "proof-$owner-$E.cbor")"
        OUT="$(cd "$work" && run "$checker" proof verify "proof-$owner-$E.cbor" --via "$VIA")"
        [[ "$(count "$OUT" '^it checks')" == "1" ]] && ok_proofs=$((ok_proofs + 1))
    done
done

hr "итог"
say "кругов: $ROUNDS; слияний: $ok_merges из $total_merges; сводок перед слиянием: $merge_summaries"
say "доказательств блоков: $ok_proofs из $total_proofs"
for row in "${confirm_rows[@]:-}"; do [[ -n "$row" ]] && say "$row"; done
check "все слияния прошли" "$ok_merges" "$total_merges"
check "все доказательства сошлись" "$ok_proofs" "$total_proofs"
if [[ "$fail" == 0 ]]; then
    echo "   всё сошлось."
else
    echo "   ЕСТЬ РАСХОЖДЕНИЯ (см. выше)"; exit 1
fi
