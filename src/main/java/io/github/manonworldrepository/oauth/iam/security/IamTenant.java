package io.github.manonworldrepository.oauth.iam.security;

import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken;

public final class IamTenant {

    private IamTenant() {}

    public static String requireTenantId(Authentication authentication) {
        if (authentication instanceof JwtAuthenticationToken jwtAuthentication) {
            String tenantId = jwtAuthentication.getToken().getClaimAsString("tenant_id");
            if (tenantId != null && !tenantId.isBlank()) {
                return tenantId;
            }
        }
        throw new AccessDeniedException("A tenant_id claim is required");
    }
}