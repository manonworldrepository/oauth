-- KEYS[1]: dedup key | KEYS[2]: sliding-window ZSET key
-- ARGV[1]: cutoff epoch ms | ARGV[2]: current epoch ms
-- ARGV[3]: eventId member | ARGV[4]: dedup TTL seconds | ARGV[5]: window TTL seconds

redis.call('ZREMRANGEBYSCORE', KEYS[2], '-inf', ARGV[1])

if redis.call('EXISTS', KEYS[1]) == 1 then
  return {1, redis.call('ZCARD', KEYS[2])}
end

redis.call('SET', KEYS[1], '1', 'EX', ARGV[4])
redis.call('ZADD', KEYS[2], ARGV[2], ARGV[3])
redis.call('EXPIRE', KEYS[2], ARGV[5])

local count = redis.call('ZCARD', KEYS[2])
return {0, count}