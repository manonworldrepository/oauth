package io.github.manonworldrepository.iamrisk.spring;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.security.authentication.AnonymousAuthenticationToken;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.web.access.intercept.RequestAuthorizationContext;

class StepUpAuthorizationManagerTest {

    @Test
    void deniesAndMarksAuthenticatedRequestWhenStepUpIsMissing() {
        StepUpAuthorizationManager manager = new StepUpAuthorizationManager((authentication, request) -> false);
        MockHttpServletRequest request = new MockHttpServletRequest();
        var authentication = UsernamePasswordAuthenticationToken.authenticated("subject", "n/a", List.of());

        assertFalse(manager.authorize(() -> authentication, new RequestAuthorizationContext(request)).isGranted());
        assertTrue(Boolean.TRUE.equals(request.getAttribute(StepUpAuthorizationManager.REQUEST_ATTRIBUTE)));
    }

    @Test
    void allowsSatisfiedStepUpWithoutMarkingChallenge() {
        StepUpAuthorizationManager manager = new StepUpAuthorizationManager((authentication, request) -> true);
        MockHttpServletRequest request = new MockHttpServletRequest();
        var authentication = UsernamePasswordAuthenticationToken.authenticated("subject", "n/a", List.of());

        assertTrue(manager.authorize(() -> authentication, new RequestAuthorizationContext(request)).isGranted());
        assertNull(request.getAttribute(StepUpAuthorizationManager.REQUEST_ATTRIBUTE));
    }

    @Test
    void doesNotChallengeUnauthenticatedOrAnonymousRequests() {
        StepUpAuthorizationManager manager = new StepUpAuthorizationManager((authentication, request) -> false);
        MockHttpServletRequest request = new MockHttpServletRequest();
        var anonymous = new AnonymousAuthenticationToken(
                "test-key", "anonymous", List.of(new SimpleGrantedAuthority("ROLE_ANONYMOUS")));

        assertFalse(manager.authorize(() -> null, new RequestAuthorizationContext(request)).isGranted());
        assertFalse(manager.authorize(() -> anonymous, new RequestAuthorizationContext(request)).isGranted());
        assertNull(request.getAttribute(StepUpAuthorizationManager.REQUEST_ATTRIBUTE));
    }

    @Test
    void failsClosedWithoutIssuingAChallengeWhenEvaluatorFails() {
        StepUpAuthorizationManager manager = new StepUpAuthorizationManager(
                (authentication, request) -> { throw new IllegalStateException("evaluator unavailable"); });
        MockHttpServletRequest request = new MockHttpServletRequest();
        var authentication = UsernamePasswordAuthenticationToken.authenticated("subject", "n/a", List.of());

        assertFalse(manager.authorize(() -> authentication, new RequestAuthorizationContext(request)).isGranted());
        assertNull(request.getAttribute(StepUpAuthorizationManager.REQUEST_ATTRIBUTE));
    }
}