#!/bin/sh
# The single argument is a directory on the disposable test filesystem.
set -eu
file=$1/payload
results=$1
test -f "$file"
run() {
    fio --name="$1" --filename="$file" --ioengine=libaio --thread=1 --direct=1 \
        --size=96M --rw="$2" --bs="$3" --iodepth="$4" --fsync="$5" \
        --time_based=1 --runtime=3 --ramp_time=1 --eta=never --output-format=json \
        --output="$results/result.json"
    echo BEGIN_WADA
    cat "$results/result.json"
    echo END_WADA
}
for depth in 1 32; do
    run read-$depth read 1M "$depth" 0
    run write-$depth write 1M "$depth" 0
    for rw in randread randwrite randrw; do
        run "$rw-$depth" "$rw" 4k "$depth" 0
    done
done
run flush32 write 4k 1 32
echo WADA_FINISHED
