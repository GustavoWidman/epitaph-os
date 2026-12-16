# What the system uses five seconds after the last thing that happened: as its
# kernel says, and as xtask, whom the record asks, sees from outside.
sleep 5
while read -r name value unit; do
    case $name in
    MemT*|MemF*|MemA*|Buffers:|Cached:|Slab:|AnonP*|KernelS*|PageT*|VmallocU*|Percpu:)
        echo "bench idle_nixos_${name%:} $value KiB" > /dev/console ;;
    esac
done < /proc/meminfo
printf '\036EPM idle_nixos\n' > /dev/console
sleep 2
