package io.github.manonworldrepository.oauth.iam.security;

import io.github.manonworldrepository.iamrisk.spring.RequireStepUp;
import org.springframework.context.annotation.Profile;
import org.springframework.stereotype.Service;

@Service
@Profile("live")
public class SensitiveOperationService {

    @RequireStepUp
    public String performSensitiveOperation() {
        return "Method-level step-up accepted.";
    }
}