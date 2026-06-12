CREATE TABLE IF NOT EXISTS flowsentry.flows_1m
(
    minute        DateTime,
    customer_id   UInt32,
    dst_addr      IPv6,
    proto         UInt8,
    dst_port      UInt16,
    packets       UInt64,
    bytes         UInt64,
    flows         UInt64,
    uniq_src      AggregateFunction(uniqCombined(12), IPv6)
)
ENGINE = AggregatingMergeTree
PARTITION BY toStartOfWeek(minute)
ORDER BY (minute, customer_id, dst_addr, proto, dst_port)
TTL minute + INTERVAL 90 DAY;

CREATE MATERIALIZED VIEW IF NOT EXISTS flowsentry.flows_1m_mv TO flowsentry.flows_1m AS
SELECT toStartOfMinute(time) AS minute, customer_id, dst_addr, proto, dst_port,
       sum(packets) AS packets, sum(bytes) AS bytes, count() AS flows,
       uniqCombinedState(12)(src_addr) AS uniq_src
FROM flowsentry.flows GROUP BY minute, customer_id, dst_addr, proto, dst_port;
