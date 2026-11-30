package com.julnow.gateway.common;

// Same error body as the services: { code, detail }
public record ErrorResponse(String code, String detail) {
}
