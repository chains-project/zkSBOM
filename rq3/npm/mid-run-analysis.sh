#!/bin/bash

## CLI
FILE="$1"
N="$2"

if [[ -z ${FILE} || -z ${N} ]]; then
	echo 'USAGE:   ./mid-run-analysis.sh <LOG_FILE> <N>'
	echo 'EXAMPLE: ./pipeline.sh npm_500_100_docker_downloads_count.log'
	exit 0
fi

if [[ ! -f ${FILE} ]]; then
	echo "File not found: '${FILE}'"
	exit 1
fi


## Main
echo ''
echo '== PARSING =='
transitives=$(cat "${FILE}" | grep '    has [[:digit:]]\+ dependencies' | head -n "${N}" | awk '{print $2}')
peers=$(cat "${FILE}" | grep '    has [[:digit:]]\+ peer' | head -n "${N}" | awk '{print $2}')

echo ''
echo '== COMPUTING STATS =='
transitive_count=0
transitive_sum=0
while IFS= read -r n; do
	echo "  tran: $n"
	transitive_count=$((transitive_count + 1))
	transitive_sum=$((transitive_sum + n))
done <<<"$(printf "%s\n" "$transitives" | awk 'NF')"

peer_count=0
peer_sum=0
while IFS= read -r n; do
	echo "  peer: $n"
	peer_count=$((peer_count + 1))
	peer_sum=$((peer_sum + n))
done <<<"$(printf "%s\n" "$peers" | awk 'NF')"

echo ''
echo '== RESULTS =='
echo "  avg # deps : $(echo "scale=2; ${transitive_sum} / ${transitive_count}" | bc) (=${transitive_sum}/${transitive_count})"
echo "  avg # peers: $(echo "scale=2; ${peer_sum} / ${peer_count}" | bc) (=${peer_sum}/${peer_count})"

edc=$(echo "scale=2; ${transitive_sum} / ${transitive_count}" | bc)
epc=$(echo "scale=2; ${peer_sum} / ${peer_count}" | bc)
pac=$(awk -v n="${epc}" 'function floor(x) { return (x == int(x)) ? x : (x < 0 ? int(x) - 1 : int(x)) } BEGIN{ print (10^floor(log(n) / log(10))) / 10 }')
edcu=$(awk -v pac="${pac}" -v edc="${edc}" 'BEGIN{ print pac * edc }')

eli=$(awk -v pac="${pac}" -v edc="${edc}" -v epc="${epc}" 'BEGIN{ printf "%.2f", ((1-pac) * (edc + epc * (1 + edc))) + (pac * edc) }')
ele=$(awk -v pac="${pac}" -v edcu="${edcu}" -v epc="${epc}" 'BEGIN{ printf "%.2f", ((1-pac) * (edcu + epc * (1 + edcu))) + (pac * (1 + edcu)) }')

echo "  E[L_i] = $eli = (1-${pac}) * (${edc} + ${epc} * (1+${edc})) + ${pac} * ${edc}"
echo "  E[L_e] = $ele = (1-${pac}) * (${edcu} + ${epc} * (1+${edcu})) + ${pac} * (1 + ${edcu})"
