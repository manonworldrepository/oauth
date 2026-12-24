package io.github.manonworldrepository.oauth.iam.risk.controller;

import io.github.manonworldrepository.oauth.iam.security.SensitiveOperationService;
import org.springframework.context.annotation.Profile;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@Profile("live")
@RequestMapping("/api/protected")
public class LiveProtectedResourceController {

    private final SensitiveOperationService sensitiveOperationService;

    public LiveProtectedResourceController(SensitiveOperationService sensitiveOperationService) {
        this.sensitiveOperationService = sensitiveOperationService;
    }

    @GetMapping("/check")
    public ProtectedResourceResponse check() {
        return new ProtectedResourceResponse("granted", "Risk-gated sample resource; no IAM data is exposed.");
    }

    @GetMapping("/manual-step-up/check")
    public ProtectedResourceResponse manuallyStepUpCheck() {
        return new ProtectedResourceResponse(
                "granted", "This resource always requires a recent high-assurance authentication.");
    }

    @GetMapping("/method-step-up/check")
    public ProtectedResourceResponse methodStepUpCheck() {
        return new ProtectedResourceResponse("granted", sensitiveOperationService.performSensitiveOperation());
    }

    public record ProtectedResourceResponse(String access, String note) {}
}