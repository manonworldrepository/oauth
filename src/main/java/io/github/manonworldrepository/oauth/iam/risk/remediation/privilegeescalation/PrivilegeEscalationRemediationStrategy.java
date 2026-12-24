package io.github.manonworldrepository.oauth.iam.risk.remediation.privilegeescalation;

import io.github.manonworldrepository.oauth.iam.risk.RiskDecision.Threat;
import io.github.manonworldrepository.oauth.iam.risk.remediation.RiskRemediationPlanner;
import io.github.manonworldrepository.oauth.iam.risk.remediation.RiskRemediationStrategy;
import java.util.List;
import org.springframework.security.core.Authentication;
import org.springframework.security.web.access.intercept.RequestAuthorizationContext;
import org.springframework.stereotype.Component;

@Component
public class PrivilegeEscalationRemediationStrategy implements RiskRemediationStrategy {

    private static final List<String> PRIVILEGED_PATHS = List.of(
            "/admin",
            "/api/admin",
            "/api/roles",
            "/api/permissions",
            "/api/access-requests",
            "/api/grants");

    @Override
    public Threat threat() {
        return Threat.PRIVILEGE_ESCALATION;
    }

    @Override
    public RiskRemediationPlanner.Action action() {
        return RiskRemediationPlanner.Action.DENY_PRIVILEGED_REQUEST_PENDING_HUMAN_REVIEW;
    }

    @Override
    public boolean allows(Authentication authentication, RequestAuthorizationContext context) {
        return !isPrivilegedRequest(context);
    }

    public static boolean isPrivilegedRequest(RequestAuthorizationContext context) {
        String path = context.getRequest().getRequestURI();
        return PRIVILEGED_PATHS.stream()
                .anyMatch(prefix -> path.equals(prefix) || path.startsWith(prefix + "/"));
    }
}