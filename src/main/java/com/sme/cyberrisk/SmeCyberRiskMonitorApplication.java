package com.sme.cyberrisk;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.scheduling.annotation.EnableScheduling;

@SpringBootApplication
@EnableScheduling
public class SmeCyberRiskMonitorApplication {

    public static void main(String[] args) {
        SpringApplication.run(SmeCyberRiskMonitorApplication.class, args);
    }
}
