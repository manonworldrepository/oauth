package io.github.manonworldrepository.iamrisk.spring;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.time.Duration;
import org.junit.jupiter.api.Test;

class IamRiskPropertiesTest {

    @Test
    void suppliesAndValidatesManualStepUpDefaults() {
        IamRiskProperties properties = new IamRiskProperties();

        assertEquals("gold", properties.getStepUpAcr());
        assertEquals(Duration.ofMinutes(5), properties.getStepUpMaxAge());
        assertThrows(IllegalArgumentException.class, () -> properties.setStepUpAcr("gold\r\nX-Injected: yes"));
        assertThrows(IllegalArgumentException.class, () -> properties.setStepUpMaxAge(Duration.ZERO));
        assertThrows(IllegalArgumentException.class, () -> properties.setStepUpMaxAge(Duration.ofMillis(1500)));
    }
}