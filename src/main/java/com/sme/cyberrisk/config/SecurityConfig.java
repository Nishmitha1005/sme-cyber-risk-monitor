package com.sme.cyberrisk.config;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.HttpMethod;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.web.SecurityFilterChain;

@Configuration
@EnableWebSecurity
public class SecurityConfig {

    @Bean
    public PasswordEncoder passwordEncoder() {
        return new BCryptPasswordEncoder();
    }

    @Bean
    public SecurityFilterChain securityFilterChain(HttpSecurity http) throws Exception {
        http
            .authorizeHttpRequests(auth -> auth
                // Public static assets & login page
                .requestMatchers("/login", "/css/**", "/js/**", "/images/**", "/error").permitAll()
                // Admin-only mutating operations & H2 database console
                .requestMatchers("/h2-console/**").hasRole("ADMIN")
                .requestMatchers(HttpMethod.POST, "/assets", "/assets/*/delete").hasRole("ADMIN")
                .requestMatchers(HttpMethod.POST, "/scan/**").hasRole("ADMIN")
                .requestMatchers(HttpMethod.POST, "/compliance/update").hasRole("ADMIN")
                .requestMatchers(HttpMethod.POST, "/alerts/**").hasRole("ADMIN")
                .requestMatchers(HttpMethod.POST, "/api/v1/**").hasRole("ADMIN")
                // Authenticated views (both ADMIN and OWNER)
                .requestMatchers("/", "/dashboard", "/assets", "/assets/*", "/compliance", "/playbook", "/report", "/alerts", "/scan/result/*", "/access-denied").hasAnyRole("ADMIN", "OWNER")
                .requestMatchers(HttpMethod.GET, "/api/v1/**").hasAnyRole("ADMIN", "OWNER")
                .anyRequest().authenticated()
            )
            .formLogin(form -> form
                .loginPage("/login")
                .defaultSuccessUrl("/dashboard", true)
                .failureUrl("/login?error=true")
                .permitAll()
            )
            .logout(logout -> logout
                .logoutUrl("/logout")
                .logoutSuccessUrl("/login?logout=true")
                .invalidateHttpSession(true)
                .deleteCookies("JSESSIONID")
                .permitAll()
            )
            .exceptionHandling(ex -> ex
                .accessDeniedPage("/access-denied")
            )
            // Allow H2 console frames and REST API calls without CSRF token rejection
            .csrf(csrf -> csrf
                .ignoringRequestMatchers("/h2-console/**", "/api/v1/**")
            )
            .headers(headers -> headers
                .frameOptions(frame -> frame.sameOrigin())
            );

        return http.build();
    }
}
