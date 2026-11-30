package com.julnow.gateway.security;

import java.util.List;
import java.util.Locale;

import org.springframework.cloud.gateway.server.mvc.filter.HttpHeadersFilter.RequestHttpHeadersFilter;
import org.springframework.http.HttpHeaders;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken;
import org.springframework.stereotype.Component;
import org.springframework.web.servlet.function.ServerRequest;

// Runs on every request the gateway sends to a service, for every route.
// Services trust these headers, so a client must never be able to send them.
@Component
public class UserHeadersFilter implements RequestHttpHeadersFilter {

    public static final String USER_ID = "X-User-Id";
    public static final String USER_ROLE = "X-User-Role";
    public static final String ADMIN_ROLE = "X-User-Admin-Role";
    public static final String PERMISSIONS = "X-User-Permissions";

    private static final String PREFIX = "x-user-";

    @Override
    public HttpHeaders apply(HttpHeaders input, ServerRequest request) {
        HttpHeaders headers = HttpHeaders.copyOf(input);

        // Remove whatever the client sent, on every path
        for (String name : List.copyOf(headers.headerNames())) {
            if (name.toLowerCase(Locale.ROOT).startsWith(PREFIX)) {
                headers.remove(name);
            }
        }

        // Only a token checked by Spring Security gives headers. No token -> no headers
        Authentication auth = SecurityContextHolder.getContext().getAuthentication();
        if (auth instanceof JwtAuthenticationToken token) {
            addUserHeaders(headers, token.getToken());
        }
        return headers;
    }

    private void addUserHeaders(HttpHeaders headers, Jwt jwt) {
        if (jwt.getSubject() == null) {
            return;
        }
        String role = jwt.getClaimAsString("role");
        headers.set(USER_ID, jwt.getSubject());
        if (role != null) {
            headers.set(USER_ROLE, role);
        }
        if (!"ADMIN".equals(role)) {
            return;
        }
        String adminRole = jwt.getClaimAsString("adminRole");
        if (adminRole != null) {
            headers.set(ADMIN_ROLE, adminRole);
        }
        List<String> perms = jwt.getClaimAsStringList("perms");
        if (perms != null && !perms.isEmpty()) {
            headers.set(PERMISSIONS, String.join(",", perms));
        }
    }
}
