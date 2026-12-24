package io.github.manonworldrepository.oauth.iam.security;

import java.util.ArrayList;
import java.util.Collection;
import java.util.List;
import java.util.Map;
import org.springframework.core.convert.converter.Converter;
import org.springframework.security.authentication.AbstractAuthenticationToken;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationConverter;
import org.springframework.security.oauth2.server.resource.authentication.JwtGrantedAuthoritiesConverter;

public class KeycloakJwtAuthenticationConverter implements Converter<Jwt, AbstractAuthenticationToken> {

    private final JwtAuthenticationConverter delegate = new JwtAuthenticationConverter();

    public KeycloakJwtAuthenticationConverter() {
        delegate.setPrincipalClaimName("preferred_username");
        JwtGrantedAuthoritiesConverter scopes = new JwtGrantedAuthoritiesConverter();
        delegate.setJwtGrantedAuthoritiesConverter(jwt -> {
            Collection<GrantedAuthority> convertedScopes = scopes.convert(jwt);
            Collection<GrantedAuthority> authorities = new ArrayList<>(
                    convertedScopes == null ? List.of() : convertedScopes);
            Object realmAccessClaim = jwt.getClaims().get("realm_access");
            if (realmAccessClaim instanceof Map<?, ?> realmAccess
                    && realmAccess.get("roles") instanceof List<?> roles) {
                roles.stream()
                        .filter(String.class::isInstance)
                        .map(String.class::cast)
                        .map(role -> new SimpleGrantedAuthority("ROLE_" + role))
                        .forEach(authorities::add);
            }
            Object amrClaim = jwt.getClaims().get("amr");
            if (amrClaim instanceof List<?> methods && methods.contains("mfa")) {
                authorities.add(new SimpleGrantedAuthority("AMR_MFA"));
            }
            if (amrClaim instanceof List<?> methods
                    && methods.stream().filter(String.class::isInstance).map(String.class::cast)
                            .anyMatch(method -> List.of("otp", "webauthn", "hwk").contains(method))) {
                authorities.add(new SimpleGrantedAuthority("AMR_ALTERNATE_FACTOR"));
            }
            return authorities;
        });
    }

    @Override
    public AbstractAuthenticationToken convert(Jwt jwt) {
        return delegate.convert(jwt);
    }
}