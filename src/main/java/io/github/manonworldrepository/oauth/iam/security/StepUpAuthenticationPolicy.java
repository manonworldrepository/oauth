package io.github.manonworldrepository.oauth.iam.security;

import jakarta.servlet.http.HttpServletRequest;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Date;
import java.util.Objects;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken;
import org.springframework.stereotype.Component;

@Component
public class StepUpAuthenticationPolicy {

    public static final String REQUEST_ATTRIBUTE = "iam.step-up.required";

    private final String requiredAcr;
    private final long maxAgeSeconds;
    private final Clock clock;

    @Autowired
    public StepUpAuthenticationPolicy(
            @Value("${iam.security.step-up-acr:gold}") String requiredAcr,
            @Value("${iam.security.step-up-max-age:5m}") Duration maxAge) {
        this(requiredAcr, maxAge, Clock.systemUTC());
    }

    public StepUpAuthenticationPolicy(String requiredAcr, Duration maxAge, Clock clock) {
        if (requiredAcr == null || !requiredAcr.matches("[A-Za-z0-9._:/-]+")) {
            throw new IllegalArgumentException("Step-up ACR must be a non-empty, header-safe value");
        }
        Objects.requireNonNull(maxAge, "maxAge");
        if (maxAge.isNegative() || maxAge.isZero() || maxAge.getNano() != 0) {
            throw new IllegalArgumentException("Step-up maximum age must be a positive whole number of seconds");
        }
        this.requiredAcr = requiredAcr;
        this.maxAgeSeconds = maxAge.toSeconds();
        this.clock = Objects.requireNonNull(clock, "clock");
    }

    public boolean isSatisfied(Authentication authentication) {
        if (!(authentication instanceof JwtAuthenticationToken jwtAuthentication)) {
            return false;
        }

        var jwt = jwtAuthentication.getToken();
        if (!requiredAcr.equals(jwt.getClaimAsString("acr"))) {
            return false;
        }

        Instant authTime = authenticationTime(jwt.getClaims().get("auth_time"));
        if (authTime == null) {
            return false;
        }

        Instant now = clock.instant();
        return !authTime.isBefore(now.minusSeconds(maxAgeSeconds))
                && !authTime.isAfter(now.plusSeconds(30));
    }

    private static Instant authenticationTime(Object value) {
        try {
            if (value instanceof Instant instant) {
                return instant;
            }
            if (value instanceof Date date) {
                return date.toInstant();
            }
            if (value instanceof Number seconds) {
                return Instant.ofEpochSecond(seconds.longValue());
            }
            if (value instanceof String text) {
                try {
                    return Instant.ofEpochSecond(Long.parseLong(text));
                } catch (NumberFormatException exception) {
                    return Instant.parse(text);
                }
            }
        } catch (RuntimeException exception) {
            return null;
        }
        return null;
    }

    public String requiredAcr() {
        return requiredAcr;
    }

    public long maxAgeSeconds() {
        return maxAgeSeconds;
    }

    public void markRequired(HttpServletRequest request) {
        request.setAttribute(REQUEST_ATTRIBUTE, Boolean.TRUE);
    }
}