# Prometheus reads what the node exporter says of the kernel, the disk, the
# network and systemd, and the blackbox exporter gets an answer from nginx and
# to a ping.
PATH=$PATH:/run/current-system/sw/bin
# value <query>: the value of the one series of a query, when there is one.
value() {
    curl -sSfG http://127.0.0.1:9090/api/v1/query --data-urlencode "query=$1" \
        | jq -r '.data.result | if length == 1 then .[0].value[1] else "\(length) series" end'
}
is() {
    local tries=0 said
    while said=$(value "$1"); [ "$said" != "$2" ]; do
        tries=$((tries + 1))
        [ $tries -lt 20 ] || { echo "$1 is '$said', not '$2'"; return 1; }
        sleep 0.5
    done
}
started=$(date +%s%N)
curl -sSf http://127.0.0.1:9100/metrics > /tmp/metrics || exit 1
echo "node exporter answered in $((($(date +%s%N) - started) / 1000000)) ms"
grep '^node_scrape_collector_success{.*} 0$' /tmp/metrics
failed=0
is 'up{job="node"}' 1 || failed=1
is 'node_uname_info{nodename="epitaph"} * 1' 1 || failed=1
is 'node_memory_MemTotal_bytes > bool 2e9' 1 || failed=1
is 'node_vmstat_pgfault > bool 0' 1 || failed=1
is 'node_intr_total > bool 0' 1 || failed=1
is 'sum(node_softnet_processed_total) > bool 0' 1 || failed=1
is 'node_filesystem_size_bytes{mountpoint="/"} > bool 1e9' 1 || failed=1
is 'node_disk_writes_completed_total{device="vda"} > bool 0' 1 || failed=1
is 'node_network_up{device=~"en.*|eth0"}' 1 || failed=1
is 'node_systemd_unit_state{name="nginx.service", state="active"}' 1 || failed=1
is 'count(count by (cpu) (node_cpu_seconds_total))' "$(nproc)" || failed=1
# The exporter shows no CPU's state when cpu0 has no file for it, as on x86.
cpus=/sys/devices/system/cpu
online='0 series'
[ ! -e $cpus/cpu0/online ] || online=$(cat $cpus/cpu[0-9]*/online | grep -cx 1)
is 'count(node_cpu_online == 1)' "$online" || failed=1
is 'node_network_carrier_changes_total{device="lo"}' 0 || failed=1
is 'node_forks_total > bool node_processes_pids' 1 || failed=1
is 'node_filefd_allocated > bool 0' 1 || failed=1
is 'node_filefd_maximum > bool node_filefd_allocated' 1 || failed=1
is 'node_time_clocksource_current_info' 1 || failed=1
is 'count(node_schedstat_running_seconds_total) == bool count(count by (cpu) (node_cpu_seconds_total))' 1 || failed=1
# A series that vanishes after it was seen means a later scrape failed:
# say why.
[ $failed = 0 ] || curl -sS http://127.0.0.1:9090/api/v1/targets \
    | jq -c '.data.activeTargets[] | {job: .labels.job, health, lastError, lastScrapeDuration}'

for probe in module=http\&target=127.0.0.1:80 module=icmp\&target=127.0.0.1; do
    curl -sSf "http://127.0.0.1:9115/probe?$probe&debug=true" > /tmp/probe || failed=1
    grep -qx 'probe_success 1' /tmp/probe || { cat /tmp/probe; failed=1; }
done
exit $failed
