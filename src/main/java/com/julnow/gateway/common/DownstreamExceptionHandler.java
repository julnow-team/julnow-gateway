package com.julnow.gateway.common;

import java.util.Map;

import org.springframework.cloud.gateway.server.mvc.common.MvcUtils;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;
import org.springframework.web.client.ResourceAccessException;

import jakarta.servlet.http.HttpServletRequest;

@RestControllerAdvice
public class DownstreamExceptionHandler {

    // The service did not answer (stopped or not started yet)
    @ExceptionHandler(ResourceAccessException.class)
    public ResponseEntity<Map<String, String>> serviceDown(HttpServletRequest request) {
        // Route ids look like "listing" or "listing-admin"
        Object routeId = request.getAttribute(MvcUtils.GATEWAY_ROUTE_ID_ATTR);
        String service = routeId == null ? "service" : routeId.toString().split("-")[0] + "-service";
        return ResponseEntity.status(HttpStatus.SERVICE_UNAVAILABLE)
                .body(Map.of("detail", service + " is not running"));
    }
}
