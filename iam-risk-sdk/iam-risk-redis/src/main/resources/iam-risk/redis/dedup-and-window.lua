-- KEYS[1]: event deduplication key; KEYS[2]: sliding-window sorted set
-- ARGV[1]: cutoff epoch ms; ARGV[2]: event epoch ms; ARGV[3]: member digest
-- ARGV[4]: dedup TTL seconds; ARGV[5]: window TTL seconds
redis.call('ZREMRANGEBYSCORE', KEYS[2], '-inf', ARGV[1])
if redis.call('EXISTS', KEYS[1]) == 1 then
  return {1, redis.call('ZCARD', KEYS[2])}
end
redis.call('SET', KEYS[1], '1', 'EX', ARGV[4])
redis.call('ZADD', KEYS[2], ARGV[2], ARGV[3])
redis.call('EXPIRE', KEYS[2], ARGV[5])
return {0, redis.call('ZCARD', KEYS[2])}