package com.example._250908_sprsecu_practice_jwtfilter.controller;

import com.example._250908_sprsecu_practice_jwtfilter.dto.LoginRequest;
import com.example._250908_sprsecu_practice_jwtfilter.security.JwtTokenProvider;
import jakarta.validation.Valid;
import lombok.RequiredArgsConstructor;
import org.springframework.http.ResponseEntity;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.time.Instant;
import java.util.Map;

@RestController
@RequestMapping("/auth")
@RequiredArgsConstructor
public class AuthController {
    private final AuthenticationManager authenticationManager;
    private final JwtTokenProvider jwtTokenProvider;
    @PostMapping("/login")
    public ResponseEntity<Map<String, Object>> login(@Valid @RequestBody LoginRequest request) {
        try {
            Authentication authentication = authenticationManager.authenticate(
                    new UsernamePasswordAuthenticationToken(
                            request.getUsername(),
                            request.getPassword()
                    )
            );
            UserDetails userDetails = (UserDetails) authentication.getPrincipal();
            String token = jwtTokenProvider.generateToken(userDetails);
            Map<String, Object> response = Map.of(
                    "success", true,
                    "token", token,
                    "tokenType", "Bearer",
                    "username", userDetails.getUsername(),
                    "authorities", userDetails.getAuthorities(),
                    "timestamp", Instant.now()
            );
            return ResponseEntity.ok(response);
        } catch(Exception e) {
            Map<String, Object> errorResponse = Map.of(
                    "success", false,
                    "message", "로그인 실패: " + e.getMessage(),
                    "timestamp", Instant.now()
            );
            return ResponseEntity.badRequest().body(errorResponse);
        }
    }
}
