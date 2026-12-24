package io.github.manonworldrepository.iamrisk.spring;

import io.github.manonworldrepository.iamrisk.core.IamRiskDecisionAgent;
import io.github.manonworldrepository.iamrisk.core.RiskSignalsProvider;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.EnableAspectJAutoProxy;
import org.springframework.security.authorization.AuthorizationManager;
import org.springframework.security.web.access.intercept.RequestAuthorizationContext;

@AutoConfiguration
@ConditionalOnClass(AuthorizationManager.class)
@EnableConfigurationProperties(IamRiskProperties.class)
@EnableAspectJAutoProxy
public class IamRiskAutoConfiguration {

    @Bean
    @ConditionalOnBean(RiskSignalsProvider.class)
    @ConditionalOnMissingBean
    IamRiskDecisionAgent iamRiskDecisionAgent(IamRiskProperties properties) {
        return new IamRiskDecisionAgent(properties.getStepUpThreshold());
    }

    @Bean
    @ConditionalOnBean({RiskSignalsProvider.class, RiskContextResolver.class, IamRiskDecisionAgent.class})
    @ConditionalOnMissingBean
    RiskAwareAuthorizationManager riskAwareAuthorizationManager(
            RiskSignalsProvider signalsProvider,
            RiskContextResolver contextResolver,
            IamRiskDecisionAgent decisionAgent,
            IamRiskProperties properties) {
        return new RiskAwareAuthorizationManager(
                signalsProvider, contextResolver, decisionAgent, properties.getMfaAuthority());
    }

    @Bean
    @ConditionalOnMissingBean
    StepUpAuthenticationEvaluator stepUpAuthenticationEvaluator(IamRiskProperties properties) {
        return (authentication, request) -> authentication.getAuthorities().stream()
                .anyMatch(authority -> properties.getMfaAuthority().equals(authority.getAuthority()));
    }

    @Bean
    @ConditionalOnMissingBean
    StepUpAuthorizationManager stepUpAuthorizationManager(StepUpAuthenticationEvaluator evaluator) {
        return new StepUpAuthorizationManager(evaluator);
    }

    @Bean
    @ConditionalOnMissingBean
    RequireStepUpAspect requireStepUpAspect(StepUpAuthenticationEvaluator evaluator) {
        return new RequireStepUpAspect(evaluator);
    }

    @Bean
    @ConditionalOnMissingBean
    StepUpAccessDeniedHandler stepUpAccessDeniedHandler(IamRiskProperties properties) {
        return new StepUpAccessDeniedHandler(properties);
    }
}