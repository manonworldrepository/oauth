package io.github.manonworldrepository.iamrisk.spring;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.springframework.context.annotation.AnnotationConfigApplicationContext;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.Import;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.authentication.AuthenticationCredentialsNotFoundException;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.web.context.request.RequestContextHolder;
import org.springframework.web.context.request.ServletRequestAttributes;

class RequireStepUpAspectTest {

    @AfterEach
    void clearThreadState() {
        SecurityContextHolder.clearContext();
        RequestContextHolder.resetRequestAttributes();
    }

    @Test
    void marksAndDeniesAnAuthenticatedMethodCallWhenStepUpIsMissing() {
        try (AnnotationConfigApplicationContext context =
                new AnnotationConfigApplicationContext(TestConfiguration.class)) {
            MockHttpServletRequest request = setRequestContext();
            authenticate(List.of());
            SensitiveOperations operations = context.getBean(SensitiveOperations.class);

            assertThrows(AccessDeniedException.class, operations::confirmTransfer);

            assertEquals(Boolean.TRUE, request.getAttribute(StepUpAuthorizationManager.REQUEST_ATTRIBUTE));
            assertEquals(0, context.getBean(AtomicInteger.class).get());
        }
    }

    @Test
    void allowsAnnotatedMethodWhenConfiguredMfaAuthorityIsPresent() {
        try (AnnotationConfigApplicationContext context =
                new AnnotationConfigApplicationContext(TestConfiguration.class)) {
            MockHttpServletRequest request = setRequestContext();
            authenticate(List.of(new SimpleGrantedAuthority("AMR_MFA")));
            SensitiveOperations operations = context.getBean(SensitiveOperations.class);

            assertEquals("confirmed", operations.confirmTransfer());

            assertNull(request.getAttribute(StepUpAuthorizationManager.REQUEST_ATTRIBUTE));
            assertEquals(1, context.getBean(AtomicInteger.class).get());
        }
    }

    @Test
    void doesNotIssueStepUpChallengeForUnauthenticatedMethodCall() {
        try (AnnotationConfigApplicationContext context =
                new AnnotationConfigApplicationContext(TestConfiguration.class)) {
            MockHttpServletRequest request = setRequestContext();
            SensitiveOperations operations = context.getBean(SensitiveOperations.class);

            assertThrows(AuthenticationCredentialsNotFoundException.class, operations::confirmTransfer);

            assertNull(request.getAttribute(StepUpAuthorizationManager.REQUEST_ATTRIBUTE));
            assertEquals(0, context.getBean(AtomicInteger.class).get());
        }
    }

    @Test
    void failsClosedWithoutHttpRequestContext() {
        try (AnnotationConfigApplicationContext context =
                new AnnotationConfigApplicationContext(TestConfiguration.class)) {
            authenticate(List.of(new SimpleGrantedAuthority("AMR_MFA")));
            SensitiveOperations operations = context.getBean(SensitiveOperations.class);

            assertThrows(AccessDeniedException.class, operations::confirmTransfer);

            assertEquals(0, context.getBean(AtomicInteger.class).get());
        }
    }

    @Test
    void failsClosedWithoutMarkingAChallengeWhenEvaluatorFails() {
        try (AnnotationConfigApplicationContext context =
                new AnnotationConfigApplicationContext(FailingEvaluatorConfiguration.class)) {
            MockHttpServletRequest request = setRequestContext();
            authenticate(List.of());
            SensitiveOperations operations = context.getBean(SensitiveOperations.class);

            assertThrows(AccessDeniedException.class, operations::confirmTransfer);

            assertNull(request.getAttribute(StepUpAuthorizationManager.REQUEST_ATTRIBUTE));
            assertEquals(0, context.getBean(AtomicInteger.class).get());
        }
    }

    private static MockHttpServletRequest setRequestContext() {
        MockHttpServletRequest request = new MockHttpServletRequest();
        RequestContextHolder.setRequestAttributes(new ServletRequestAttributes(request));
        return request;
    }

    private static void authenticate(List<SimpleGrantedAuthority> authorities) {
        SecurityContextHolder.getContext().setAuthentication(
                UsernamePasswordAuthenticationToken.authenticated("subject", "n/a", authorities));
    }

    @Configuration(proxyBeanMethods = false)
    @Import(IamRiskAutoConfiguration.class)
    static class TestConfiguration {

        @Bean
        AtomicInteger methodInvocations() {
            return new AtomicInteger();
        }

        @Bean
        SensitiveOperations sensitiveOperations(AtomicInteger methodInvocations) {
            return new SensitiveOperations(methodInvocations);
        }
    }

    @Configuration(proxyBeanMethods = false)
    @Import(IamRiskAutoConfiguration.class)
    static class FailingEvaluatorConfiguration {

        @Bean
        StepUpAuthenticationEvaluator stepUpAuthenticationEvaluator() {
            return (authentication, request) -> {
                throw new IllegalStateException("evaluator unavailable");
            };
        }

        @Bean
        AtomicInteger methodInvocations() {
            return new AtomicInteger();
        }

        @Bean
        SensitiveOperations sensitiveOperations(AtomicInteger methodInvocations) {
            return new SensitiveOperations(methodInvocations);
        }
    }

    static class SensitiveOperations {

        private final AtomicInteger invocations;

        SensitiveOperations(AtomicInteger invocations) {
            this.invocations = invocations;
        }

        @RequireStepUp
        public String confirmTransfer() {
            invocations.incrementAndGet();
            return "confirmed";
        }
    }
}