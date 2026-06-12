CREATE TABLE IF NOT EXISTS flowsentry.flows_1h
(
    hour         DateTime,
    customer_id  UInt32,
    exporter_ip  IPv6,
    in_if        UInt32,
    direction    Enum8('unknown'=0,'ingress'=1,'egress'=2),
    packets      UInt64,
    bytes        UInt64,
    flows        UInt64
)
ENGINE = SummingMergeTree
PARTITION BY toStartOfMonth(hour)
ORDER BY (hour, customer_id, exporter_ip, in_if, direction)
TTL hour + INTERVAL 730 DAY;

CREATE MATERIALIZED VIEW IF NOT EXISTS flowsentry.flows_1h_mv TO flowsentry.flows_1h AS
SELECT toStartOfHour(time) AS hour, customer_id, exporter_ip, in_if, direction,
       sum(packets) AS packets, sum(bytes) AS bytes, count() AS flows
FROM flowsentry.flows GROUP BY hour, customer_id, exporter_ip, in_if, direction;
