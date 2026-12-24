package io.github.manonworldrepository.iamrisk.spring;

import io.github.manonworldrepository.iamrisk.core.IamRiskDecisionAgent;
import io.github.manonworldrepository.iamrisk.core.RiskSignalsProvider;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.security.authorization.AuthorizationManager;
import org.springframework.security.web.access.intercept.RequestAuthorizationContext;

@AutoConfiguration
@ConditionalOnClass(AuthorizationManager.class)
@EnableConfigurationProperties(IamRiskProperties.class)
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
}