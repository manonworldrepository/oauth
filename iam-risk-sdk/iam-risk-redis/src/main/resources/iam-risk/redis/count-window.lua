-- KEYS[1]: sliding-window sorted set; ARGV[1]: cutoff epoch ms
redis.call('ZREMRANGEBYSCORE', KEYS[1], '-inf', ARGV[1])
return redis.call('ZCARD', KEYS[1])