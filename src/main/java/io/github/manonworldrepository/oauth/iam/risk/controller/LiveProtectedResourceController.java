package io.github.manonworldrepository.oauth.iam.risk.controller;

import org.springframework.context.annotation.Profile;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@Profile("live")
@RequestMapping("/api/protected")
public class LiveProtectedResourceController {

    @GetMapping("/check")
    public ProtectedResourceResponse check() {
        return new ProtectedResourceResponse("granted", "Risk-gated sample resource; no IAM data is exposed.");
    }

    public record ProtectedResourceResponse(String access, String note) {}
}