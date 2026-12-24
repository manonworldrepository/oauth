package io.github.manonworldrepository.iamrisk.redis;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.util.HexFormat;
import java.util.List;
import java.util.Objects;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.data.redis.core.script.RedisScript;

public class RedisVelocityStore {

    private final StringRedisTemplate redis;
    private final RedisScript<List> dedupAndWindowScript;
    private final RedisScript<Long> countWindowScript;
    private final byte[] hmacSecret;

    public RedisVelocityStore(
            StringRedisTemplate redis,
            RedisScript<List> dedupAndWindowScript,
            RedisScript<Long> countWindowScript,
            String hmacSecret) {
        if (hmacSecret == null || hmacSecret.getBytes(StandardCharsets.UTF_8).length < 32) {
            throw new IllegalArgumentException("Velocity HMAC secret must contain at least 32 bytes");
        }
        this.redis = Objects.requireNonNull(redis, "redis");
        this.dedupAndWindowScript = Objects.requireNonNull(dedupAndWindowScript, "dedupAndWindowScript");
        this.countWindowScript = Objects.requireNonNull(countWindowScript, "countWindowScript");
        this.hmacSecret = hmacSecret.getBytes(StandardCharsets.UTF_8);
    }

    public VelocityResult recordEvent(
            String tenantId, String subjectId, String metric, String eventId,
            long nowEpochMs, long windowMs, long ttlSeconds) {
        return recordEvent(tenantId, subjectId, metric, eventId, eventId, nowEpochMs, windowMs, ttlSeconds);
    }

    public VelocityResult recordEvent(
            String tenantId, String subjectId, String metric, String eventId, String member,
            long nowEpochMs, long windowMs, long ttlSeconds) {
        requireText(tenantId, "tenantId");
        requireText(subjectId, "subjectId");
        requireText(metric, "metric");
        requireText(eventId, "eventId");
        requireText(member, "member");
        if (nowEpochMs < 0 || windowMs <= 0 || ttlSeconds <= 0) {
            throw new IllegalArgumentException("Timestamp must be non-negative and window/TTL must be positive");
        }

        String tenantTag = digest(tenantId, "tenant");
        String dedupKey = "iam:dedup:{" + tenantTag + "}:" + digest(tenantId, eventId);
        String windowKey = windowKey(tenantId, subjectId, metric);
        long cutoff = Math.max(0, nowEpochMs - windowMs);
        List<?> result = redis.execute(dedupAndWindowScript, List.of(dedupKey, windowKey),
                String.valueOf(cutoff), String.valueOf(nowEpochMs), digest(tenantId, member),
                String.valueOf(ttlSeconds), String.valueOf(ttlSeconds));
        if (result == null || result.size() < 2) {
            throw new IllegalStateException("Unexpected Lua script response: " + result);
        }
        return new VelocityResult(asLong(result.get(0)) == 1, asLong(result.get(1)));
    }

    public long countWindow(String tenantId, String subjectId, String metric, long nowEpochMs, long windowMs) {
        requireText(tenantId, "tenantId");
        requireText(subjectId, "subjectId");
        requireText(metric, "metric");
        if (nowEpochMs < 0 || windowMs <= 0) {
            throw new IllegalArgumentException("Timestamp must be non-negative and window must be positive");
        }
        Long count = redis.execute(countWindowScript, List.of(windowKey(tenantId, subjectId, metric)),
                String.valueOf(Math.max(0, nowEpochMs - windowMs)));
        return count == null ? 0 : count;
    }

    private String windowKey(String tenantId, String subjectId, String metric) {
        return "iam:vel:{" + digest(tenantId, "tenant") + "}:" + digest(tenantId, subjectId)
                + ":" + digest(tenantId, metric);
    }

    private String digest(String tenantId, String value) {
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(hmacSecret, "HmacSHA256"));
            mac.update(tenantId.getBytes(StandardCharsets.UTF_8));
            mac.update((byte) 0);
            return HexFormat.of().formatHex(mac.doFinal(value.getBytes(StandardCharsets.UTF_8)));
        } catch (GeneralSecurityException exception) {
            throw new IllegalStateException("HMAC-SHA256 is unavailable", exception);
        }
    }

    private static void requireText(String value, String name) {
        if (value == null || value.isBlank()) {
            throw new IllegalArgumentException(name + " must not be blank");
        }
    }

    private static long asLong(Object value) {
        Objects.requireNonNull(value, "Lua result item");
        return value instanceof Number number ? number.longValue() : Long.parseLong(value.toString());
    }

    public record VelocityResult(boolean duplicate, long windowCount) {}
}