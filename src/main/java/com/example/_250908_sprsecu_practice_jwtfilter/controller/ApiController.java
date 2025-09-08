package com.example._250908_sprsecu_practice_jwtfilter.controller;

import com.example._250908_sprsecu_practice_jwtfilter.security.JwtAuthenticationToken;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

import java.time.Instant;
import java.util.Map;

@RestController
public class ApiController {
    @GetMapping("/public")
    public ResponseEntity<Map<String, Object>> publicEndpoint() {
        return ResponseEntity.ok(Map.of(
                "message", "공개 API - 인증 불필요",
                "timestamp", Instant.now()
        ));
    }
    @GetMapping("/api/profile")
    public ResponseEntity<Map<String, Object>> getProfile(Authentication authentication) {
        Map<String, Object> profile = Map.of(
                "username", authentication.getName(),
                "authorities", authentication.getAuthorities(),
                "authenticated", authentication.isAuthenticated(),
                "authType", authentication.getClass().getSimpleName(),
                "timestamp", Instant.now()
        );
        // JWT 인증인 경우 추가 정보
        if (authentication instanceof JwtAuthenticationToken jwtAuth) {
            profile = Map.of(
                    "username", authentication.getName(),
                    "authorities", authentication.getAuthorities(),
                    "authenticated", authentication.isAuthenticated(),
                    "authType", "JWT Authentication",
                    "hasToken", jwtAuth.getToken() != null,
                    "timestamp", Instant.now()
            );
        }
        return ResponseEntity.ok(profile);
    }
    @GetMapping("/api/user/data")
    public ResponseEntity<Map<String, Object>> getUserData(Authentication authentication) {
        return ResponseEntity.ok(Map.of(
                "message", "사용자 전용 데이터",
                "user", authentication.getName(),
                "data", Map.of("preferences", "dark-mode", "notifications", true),
                "timestamp", Instant.now()
        ));
    }
    @GetMapping("/api/admin/stats")
    public ResponseEntity<Map<String, Object>> getAdminStats(Authentication authentication) {
        return ResponseEntity.ok(Map.of(
                "message", "관리자 전용 통계",
                "admin", authentication.getName(),
                "stats", Map.of("totalUsers", 1500, "activeUsers", 230),
                "timestamp", Instant.now()
        ));
    }
}
