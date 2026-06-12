CREATE DATABASE IF NOT EXISTS flowsentry;

CREATE TABLE IF NOT EXISTS flowsentry.flows
(
    time            DateTime CODEC(DoubleDelta, LZ4),
    exporter_ip     IPv6,
    flow_type       Enum8('netflow_v5'=1,'netflow_v9'=2,'ipfix'=3,'sflow'=4),
    direction       Enum8('unknown'=0,'ingress'=1,'egress'=2),
    in_if           UInt32,
    out_if          UInt32,
    in_if_name      LowCardinality(String),
    out_if_name     LowCardinality(String),
    src_addr        IPv6,
    dst_addr        IPv6,
    src_port        UInt16,
    dst_port        UInt16,
    proto           UInt8,
    tcp_flags       UInt8,
    packets         UInt64,
    bytes           UInt64,
    sampling_rate   UInt32,
    src_asn         UInt32,
    dst_asn         UInt32,
    src_country     LowCardinality(FixedString(2)),
    dst_country     LowCardinality(FixedString(2)),
    customer_id     UInt32,
    reseller_id     UInt32
)
ENGINE = MergeTree
PARTITION BY toDate(time)
ORDER BY (toStartOfFiveMinutes(time), exporter_ip, dst_addr, src_addr)
TTL time + INTERVAL 7 DAY
SETTINGS index_granularity = 8192, ttl_only_drop_parts = 1;

ALTER TABLE flowsentry.flows ADD INDEX IF NOT EXISTS idx_dst dst_addr TYPE bloom_filter(0.01) GRANULARITY 4;
ALTER TABLE flowsentry.flows ADD INDEX IF NOT EXISTS idx_customer customer_id TYPE set(1000) GRANULARITY 4;
