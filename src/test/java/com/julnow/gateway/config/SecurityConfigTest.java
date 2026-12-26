package com.julnow.gateway.config;

import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.options;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.time.Duration;
import java.time.Instant;
import java.util.List;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;

import com.julnow.gateway.TestTokens;

// Requests that pass the check reach the route and get 503, because no service runs in tests
@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
class SecurityConfigTest {

    private static final String ADMIN_ORIGIN = "http://localhost:5173";

    @Autowired
    private MockMvc mockMvc;

    @Value("${julnow.jwt.secret}")
    private String secret;

    @Test
    void loginPathsAreOpen() throws Exception {
        for (String path : List.of("/api/admin/auth/login", "/api/admin/auth/mfa", "/api/admin/auth/mfa/resend")) {
            mockMvc.perform(post(path).contentType(MediaType.APPLICATION_JSON).content("{}"))
                    .andExpect(status().isServiceUnavailable());
        }
    }

    @Test
    void expiredTokenIsIgnoredOnAdminLogin() throws Exception {
        String token = token(secret, "julnow-auth", "ADMIN", Instant.now().minus(Duration.ofHours(2)));

        mockMvc.perform(post("/api/admin/auth/login").header(HttpHeaders.AUTHORIZATION, "Bearer " + token)
                        .contentType(MediaType.APPLICATION_JSON).content("{}"))
                .andExpect(status().isServiceUnavailable());
    }

    @Test
    void expiredTokenIsIgnoredOnMobileLogin() throws Exception {
        String token = token(secret, "julnow-auth", "TENANT", Instant.now().minus(Duration.ofHours(2)));

        for (String path : List.of("/api/auth/login", "/api/auth/register", "/api/auth/otp/verify", "/api/auth/otp/resend")) {
            mockMvc.perform(post(path).header(HttpHeaders.AUTHORIZATION, "Bearer " + token)
                            .contentType(MediaType.APPLICATION_JSON).content("{}"))
                    .andExpect(status().isServiceUnavailable());
        }
    }

    @Test
    void expiredTokenIs401OnOtherMobileAuthPaths() throws Exception {
        String token = token(secret, "julnow-auth", "TENANT", Instant.now().minus(Duration.ofHours(2)));

        mockMvc.perform(post("/api/auth/upgrade-to-owner").header(HttpHeaders.AUTHORIZATION, "Bearer " + token))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.code").value("UNAUTHORIZED"));
    }

    @Test
    void healthIsOpen() throws Exception {
        mockMvc.perform(get("/actuator/health"))
                .andExpect(status().isOk());
    }

    @Test
    void otherAdminAuthPathNeedsToken() throws Exception {
        mockMvc.perform(post("/api/admin/auth/logout"))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void adminPathWithoutTokenIs401() throws Exception {
        mockMvc.perform(get("/api/admin/me"))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.code").value("UNAUTHORIZED"))
                .andExpect(jsonPath("$.detail").exists());
    }

    @Test
    void badSignatureIs401() throws Exception {
        String token = token("another-secret-that-is-also-32-bytes-long", "julnow-auth", "ADMIN", Instant.now());

        mockMvc.perform(get("/api/admin/me").header(HttpHeaders.AUTHORIZATION, "Bearer " + token))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.code").value("UNAUTHORIZED"));
    }

    @Test
    void expiredTokenIs401() throws Exception {
        String token = token(secret, "julnow-auth", "ADMIN", Instant.now().minus(Duration.ofHours(2)));

        mockMvc.perform(get("/api/admin/me").header(HttpHeaders.AUTHORIZATION, "Bearer " + token))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.code").value("UNAUTHORIZED"));
    }

    @Test
    void wrongIssuerIs401() throws Exception {
        String token = token(secret, "someone-else", "ADMIN", Instant.now());

        mockMvc.perform(get("/api/admin/me").header(HttpHeaders.AUTHORIZATION, "Bearer " + token))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.code").value("UNAUTHORIZED"));
    }

    @Test
    void nonAdminTokenIs403() throws Exception {
        String token = token(secret, "julnow-auth", "TENANT", Instant.now());

        mockMvc.perform(get("/api/admin/me").header(HttpHeaders.AUTHORIZATION, "Bearer " + token))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.code").value("FORBIDDEN"));
    }

    @Test
    void tokenWithoutRoleIs403() throws Exception {
        String token = token(secret, "julnow-auth", null, Instant.now());

        mockMvc.perform(get("/api/admin/me").header(HttpHeaders.AUTHORIZATION, "Bearer " + token))
                .andExpect(status().isForbidden());
    }

    @Test
    void adminTokenPasses() throws Exception {
        String token = token(secret, "julnow-auth", "ADMIN", Instant.now());

        mockMvc.perform(get("/api/admin/me").header(HttpHeaders.AUTHORIZATION, "Bearer " + token))
                .andExpect(status().isServiceUnavailable());
    }

    @Test
    void mobilePathWithoutTokenPasses() throws Exception {
        mockMvc.perform(get("/api/bookings"))
                .andExpect(status().isServiceUnavailable());
    }

    @Test
    void mobilePathWithValidTokenPasses() throws Exception {
        String token = token(secret, "julnow-auth", "TENANT", Instant.now());

        mockMvc.perform(get("/api/bookings").header(HttpHeaders.AUTHORIZATION, "Bearer " + token))
                .andExpect(status().isServiceUnavailable());
    }

    @Test
    void mobilePathWithBadTokenIs401() throws Exception {
        mockMvc.perform(get("/api/bookings").header(HttpHeaders.AUTHORIZATION, "Bearer not-a-real-token"))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.code").value("UNAUTHORIZED"));
    }

    @Test
    void categoriesIgnoreExpiredToken() throws Exception {
        String token = token(secret, "julnow-auth", "TENANT", Instant.now().minus(Duration.ofHours(2)));

        mockMvc.perform(get("/api/categories").header(HttpHeaders.AUTHORIZATION, "Bearer " + token))
                .andExpect(status().isServiceUnavailable());
    }

    @Test
    void categoriesIgnoreBadToken() throws Exception {
        mockMvc.perform(get("/api/categories").header(HttpHeaders.AUTHORIZATION, "Bearer not-a-real-token"))
                .andExpect(status().isServiceUnavailable());
    }

    @Test
    void onlyExactCategoriesPathIsPublic() throws Exception {
        for (String path : List.of("/api/categories/1", "/api/categories/", "/api/bookings")) {
            mockMvc.perform(get(path).header(HttpHeaders.AUTHORIZATION, "Bearer not-a-real-token"))
                    .andExpect(status().isUnauthorized());
        }
    }

    @Test
    void guestWithOldTokenCanBrowseListings() throws Exception {
        String expired = token(secret, "julnow-auth", "TENANT", Instant.now().minus(Duration.ofHours(2)));

        for (String path : List.of("/api/listings", "/api/listings?page=1&q=room", "/api/listings/12",
                "/api/listings/photos/3f0c9a52-7d1e-4b8a-9c36-5e2f81d7a604.jpg")) {
            for (String token : List.of(expired, "not-a-real-token")) {
                mockMvc.perform(get(path).header(HttpHeaders.AUTHORIZATION, "Bearer " + token))
                        .andExpect(status().isServiceUnavailable());
            }
        }
    }

    @Test
    void otherListingPathsStillCheckTheToken() throws Exception {
        String expired = token(secret, "julnow-auth", "OWNER", Instant.now().minus(Duration.ofHours(2)));

        for (MockHttpServletRequestBuilder request : List.of(
                get("/api/listings/mine"),
                get("/api/listings/abc"),
                get("/api/listings/"),
                get("/api/listings/12/anything"),
                get("/api/listings/photos"),
                get("/api/listings/photos/a/b"),
                delete("/api/listings/photos/a.jpg"),
                post("/api/listings/12/photos"),
                put("/api/listings/12/photos/order"),
                delete("/api/listings/12/photos/3"),
                get("/api/admin/listings"),
                post("/api/listings"),
                put("/api/listings/12"),
                delete("/api/listings/12"),
                post("/api/listings/12/resubmit"))) {
            mockMvc.perform(request.header(HttpHeaders.AUTHORIZATION, "Bearer " + expired))
                    .andExpect(status().isUnauthorized())
                    .andExpect(jsonPath("$.code").value("UNAUTHORIZED"));
        }
    }

    // 404 and not 503: there is no route, so the request never leaves the gateway
    @Test
    void internalPathsAreNotRouted() throws Exception {
        String owner = token(secret, "julnow-auth", "OWNER", Instant.now());
        String admin = token(secret, "julnow-auth", "ADMIN", Instant.now());

        for (MockHttpServletRequestBuilder request : List.of(
                get("/internal/owners/12/plan"),
                get("/internal/owners/12/plan").header(HttpHeaders.AUTHORIZATION, "Bearer " + owner),
                get("/internal/owners/12/plan").header(HttpHeaders.AUTHORIZATION, "Bearer " + admin),
                get("/internal/owners/12/plan").header("X-Internal-Secret", "any-value"),
                get("/internal/listings/12"),
                post("/internal/owners/12/listings/pause"),
                post("/internal/owners/12/listings/reinstate")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + owner))) {
            mockMvc.perform(request).andExpect(status().isNotFound());
        }
    }

    @Test
    void preflightIsNotBlocked() throws Exception {
        mockMvc.perform(options("/api/admin/me")
                        .header(HttpHeaders.ORIGIN, ADMIN_ORIGIN)
                        .header(HttpHeaders.ACCESS_CONTROL_REQUEST_METHOD, "GET")
                        .header(HttpHeaders.ACCESS_CONTROL_REQUEST_HEADERS, "Authorization"))
                .andExpect(status().isOk())
                .andExpect(header().string(HttpHeaders.ACCESS_CONTROL_ALLOW_ORIGIN, ADMIN_ORIGIN));
    }

    @Test
    void retryAfterIsExposed() throws Exception {
        mockMvc.perform(post("/api/admin/auth/mfa/resend").header(HttpHeaders.ORIGIN, ADMIN_ORIGIN))
                .andExpect(header().string(HttpHeaders.ACCESS_CONTROL_EXPOSE_HEADERS, "Retry-After"));
    }

    @Test
    void shortSecretIsRejected() {
        assertThrows(IllegalStateException.class, () -> new JwtConfig().jwtDecoder("too-short"));
    }

    private String token(String key, String issuer, String role, Instant issuedAt) {
        return TestTokens.sign(key, TestTokens.claims(issuer, "1", role, issuedAt).build());
    }
}
