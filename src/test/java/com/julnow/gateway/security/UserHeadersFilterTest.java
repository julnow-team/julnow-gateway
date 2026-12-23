package com.julnow.gateway.security;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.atomic.AtomicReference;

import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;

import com.julnow.gateway.TestTokens;
import com.sun.net.httpserver.Headers;
import com.sun.net.httpserver.HttpServer;

// The routes point to a small fake service that keeps the headers it received
@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
class UserHeadersFilterTest {

    private static final AtomicReference<Headers> received = new AtomicReference<>();
    private static HttpServer fakeService;

    @Autowired
    private MockMvc mockMvc;

    @Value("${julnow.jwt.secret}")
    private String secret;

    @DynamicPropertySource
    static void routesToFakeService(DynamicPropertyRegistry registry) throws IOException {
        fakeService = HttpServer.create(new InetSocketAddress("localhost", 0), 0);
        fakeService.createContext("/", exchange -> {
            exchange.getRequestBody().readAllBytes();
            received.set(exchange.getRequestHeaders());
            byte[] body = "{}".getBytes(StandardCharsets.UTF_8);
            exchange.getResponseHeaders().set("Content-Type", "application/json");
            exchange.sendResponseHeaders(200, body.length);
            try (OutputStream out = exchange.getResponseBody()) {
                out.write(body);
            }
        });
        fakeService.start();

        String url = "http://localhost:" + fakeService.getAddress().getPort();
        registry.add("AUTH_SERVICE_URL", () -> url);
        registry.add("LISTING_SERVICE_URL", () -> url);
        registry.add("BOOKING_SERVICE_URL", () -> url);
    }

    @AfterAll
    static void stopFakeService() {
        fakeService.stop(0);
    }

    @BeforeEach
    void clear() {
        received.set(null);
    }

    @Test
    void clientHeadersAreRemovedOnPublicPath() throws Exception {
        mockMvc.perform(post("/api/admin/auth/login")
                        .header("X-User-Id", "99")
                        .header("X-User-Role", "ADMIN")
                        .header("x-user-permissions", "USERS_EDIT")
                        .contentType(MediaType.APPLICATION_JSON).content("{}"))
                .andExpect(status().isOk());

        assertNoUserHeaders();
    }

    @Test
    void clientHeadersAreRemovedOnMobilePathWithoutToken() throws Exception {
        mockMvc.perform(get("/api/bookings").header("X-User-Id", "99").header("X-User-Role", "OWNER"))
                .andExpect(status().isOk());

        assertNoUserHeaders();
    }

    @Test
    void clientHeadersAreRemovedOnCategories() throws Exception {
        mockMvc.perform(get("/api/categories").header("X-User-Id", "99").header("X-User-Role", "ADMIN"))
                .andExpect(status().isOk());

        assertNoUserHeaders();
    }

    // The token is ignored on a public path, so even a valid one gives no headers
    @Test
    void validTokenGivesNoHeadersOnCategories() throws Exception {
        String token = TestTokens.sign(secret, TestTokens.claims("julnow-auth", "7", "TENANT", Instant.now()).build());

        mockMvc.perform(get("/api/categories")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + token)
                        .header("X-User-Id", "99"))
                .andExpect(status().isOk());

        assertNoUserHeaders();
    }

    @Test
    void publicListingsGetNoUserHeaders() throws Exception {
        String token = TestTokens.sign(secret, TestTokens.claims("julnow-auth", "7", "TENANT", Instant.now()).build());

        for (String path : List.of("/api/listings", "/api/listings/12", "/api/listings/photos/a.jpg")) {
            received.set(null);
            mockMvc.perform(get(path)
                            .header(HttpHeaders.AUTHORIZATION, "Bearer " + token)
                            .header("X-User-Id", "99")
                            .header("X-User-Role", "ADMIN"))
                    .andExpect(status().isOk());

            assertNoUserHeaders();
        }
    }

    @Test
    void adminTokenGivesAdminHeaders() throws Exception {
        String token = TestTokens.sign(secret, TestTokens.claims("julnow-auth", "5", "ADMIN", Instant.now())
                .claim("adminRole", "FINANCE")
                .claim("perms", List.of("OVERVIEW_VIEW", "PAYMENTS_VIEW"))
                .build());

        mockMvc.perform(get("/api/admin/me")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + token)
                        .header("X-User-Id", "99")
                        .header("X-User-Permissions", "USERS_EDIT"))
                .andExpect(status().isOk());

        Headers headers = received.get();
        assertEquals(List.of("5"), headers.get("X-User-Id"));
        assertEquals(List.of("ADMIN"), headers.get("X-User-Role"));
        assertEquals(List.of("FINANCE"), headers.get("X-User-Admin-Role"));
        assertEquals(List.of("OVERVIEW_VIEW,PAYMENTS_VIEW"), headers.get("X-User-Permissions"));
    }

    @Test
    void tenantTokenGivesOnlyIdAndRole() throws Exception {
        String token = TestTokens.sign(secret, TestTokens.claims("julnow-auth", "7", "TENANT", Instant.now()).build());

        mockMvc.perform(get("/api/bookings")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + token)
                        .header("X-User-Admin-Role", "SUPER_ADMIN"))
                .andExpect(status().isOk());

        Headers headers = received.get();
        assertEquals(List.of("7"), headers.get("X-User-Id"));
        assertEquals(List.of("TENANT"), headers.get("X-User-Role"));
        assertNull(headers.get("X-User-Admin-Role"));
        assertNull(headers.get("X-User-Permissions"));
    }

    private void assertNoUserHeaders() {
        Headers headers = received.get();
        assertTrue(headers.keySet().stream().noneMatch(name -> name.toLowerCase(Locale.ROOT).startsWith("x-user-")),
                "No X-User-* header should reach the service, got " + headers.keySet());
    }
}
