#!/bin/bash

## CLI
FILE="$1"
N="$2"

if [[ -z ${FILE} || -z ${N} ]]; then
	echo 'USAGE:   ./mid-run-analysis.sh <LOG_FILE> <N>'
	echo 'EXAMPLE: ./pipeline.sh apps_500_100_downloads.log'
	exit 0
fi

if [[ ! -f ${FILE} ]]; then
	echo "File not found: '${FILE}'"
	exit 1
fi


## Main
echo ''
echo '== PARSING =='
counts=$(cat "${FILE}" | grep 'Computing total for non-zero dependency containers, adding' | head -n "${N}" | awk '{print $8}')

echo ''
echo '== COMPUTING STATS =='
count=0
sum=0
while IFS= read -r n; do
	echo "  tran: $n"
	count=$((count + 1))
	sum=$((sum + n))
done <<<"$(printf "%s\n" "$counts" | awk 'NF')"

echo ''
echo '== RESULTS =='
echo "  avg # (non-zero) deps overall : $(echo "scale=2; ${sum} / ${count}" | bc) (=${sum}/${count})"
