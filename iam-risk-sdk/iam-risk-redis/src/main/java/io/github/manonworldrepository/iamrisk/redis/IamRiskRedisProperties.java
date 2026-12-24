package io.github.manonworldrepository.iamrisk.redis;

public class IamRiskRedisProperties {

    private String hmacSecret;

    public String getHmacSecret() {
        return hmacSecret;
    }

    public void setHmacSecret(String hmacSecret) {
        this.hmacSecret = hmacSecret;
    }
}