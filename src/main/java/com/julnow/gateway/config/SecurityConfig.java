package com.julnow.gateway.config;

import java.util.Arrays;
import java.util.stream.Stream;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.HttpMethod;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationConverter;
import org.springframework.security.oauth2.server.resource.authentication.JwtGrantedAuthoritiesConverter;
import org.springframework.security.oauth2.server.resource.web.BearerTokenResolver;
import org.springframework.security.oauth2.server.resource.web.DefaultBearerTokenResolver;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.servlet.util.matcher.PathPatternRequestMatcher;
import org.springframework.security.web.util.matcher.OrRequestMatcher;
import org.springframework.security.web.util.matcher.RequestMatcher;

import com.julnow.gateway.common.RestAccessDeniedHandler;
import com.julnow.gateway.common.RestAuthenticationEntryPoint;

@Configuration
public class SecurityConfig {

    // Open without a token. A token sent here is ignored, so an old token can't block login.
    // Add new mobile auth paths here (forgot password...)
    private static final String[] PUBLIC_PATHS = {
            // Spring forwards errors to /error, it must stay open
            "/error",
            "/actuator/health",
            // Admin login steps, before the admin has a token
            "/api/admin/auth/login",
            "/api/admin/auth/mfa",
            "/api/admin/auth/mfa/resend",
            // Mobile login and sign up
            "/api/auth/login",
            "/api/auth/register",
            "/api/auth/otp/verify",
            "/api/auth/otp/resend",
            // Category list, any method on purpose. Writes never go here,
            // admin writes use /api/admin/categories (token needed)
            "/api/categories"
    };

    // Open for GET only, the same path is used for owner writes.
    // Numeric id only, so /api/listings/mine never matches
    private static final String[] PUBLIC_GET_PATHS = {
            "/api/listings",
            "/api/listings/{id:\\d+}",
            // Photo files, the image widgets send no token
            "/api/listings/photos/*"
    };

    private static final RequestMatcher PUBLIC = new OrRequestMatcher(Stream.concat(
            Arrays.stream(PUBLIC_PATHS)
                    .map(path -> (RequestMatcher) PathPatternRequestMatcher.withDefaults().matcher(path)),
            Arrays.stream(PUBLIC_GET_PATHS)
                    .map(path -> (RequestMatcher) PathPatternRequestMatcher.withDefaults().matcher(HttpMethod.GET, path)))
            .toList());

    private final RestAuthenticationEntryPoint authenticationEntryPoint;
    private final RestAccessDeniedHandler accessDeniedHandler;

    public SecurityConfig(RestAuthenticationEntryPoint authenticationEntryPoint,
                          RestAccessDeniedHandler accessDeniedHandler) {
        this.authenticationEntryPoint = authenticationEntryPoint;
        this.accessDeniedHandler = accessDeniedHandler;
    }

    @Bean
    public SecurityFilterChain securityFilterChain(HttpSecurity http) throws Exception {
        http
                .csrf(csrf -> csrf.disable())
                .cors(Customizer.withDefaults())
                .sessionManagement(session -> session.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
                .exceptionHandling(errors -> errors
                        .authenticationEntryPoint(authenticationEntryPoint)
                        .accessDeniedHandler(accessDeniedHandler))
                // Outside the public paths, a token that is sent must be valid
                .oauth2ResourceServer(oauth2 -> oauth2
                        .bearerTokenResolver(tokenResolver())
                        .authenticationEntryPoint(authenticationEntryPoint)
                        .accessDeniedHandler(accessDeniedHandler)
                        .jwt(jwt -> jwt.jwtAuthenticationConverter(roleConverter())))
                .authorizeHttpRequests(auth -> auth
                        .requestMatchers(PUBLIC).permitAll()
                        .requestMatchers("/api/admin/**").hasRole("ADMIN")
                        // Mobile paths: the token is optional, the service decides
                        .anyRequest().permitAll());

        return http.build();
    }

    private BearerTokenResolver tokenResolver() {
        DefaultBearerTokenResolver resolver = new DefaultBearerTokenResolver();
        return request -> PUBLIC.matches(request) ? null : resolver.resolve(request);
    }

    // The "role" claim (ADMIN, OWNER, TENANT) becomes ROLE_ADMIN and so on
    private JwtAuthenticationConverter roleConverter() {
        JwtGrantedAuthoritiesConverter authorities = new JwtGrantedAuthoritiesConverter();
        authorities.setAuthoritiesClaimName("role");
        authorities.setAuthorityPrefix("ROLE_");

        JwtAuthenticationConverter converter = new JwtAuthenticationConverter();
        converter.setJwtGrantedAuthoritiesConverter(authorities);
        return converter;
    }
}
