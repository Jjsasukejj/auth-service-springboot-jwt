package com.identity.authservice.controller;

import com.identity.authservice.security.JwtService;
import com.identity.authservice.service.AuthService;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.*;
import org.springframework.security.core.context.SecurityContextHolder;

import java.util.Map;

@RestController
@RequestMapping("/auth")
public class AuthController {
    private final AuthService authService;
    private final JwtService jwtService;

    public AuthController(AuthService authService, JwtService jwtService)
    {
        this.authService = authService;
        this.jwtService = jwtService;
    }

    @PostMapping("/login")
    public ResponseEntity<?> login(@RequestParam String username, @RequestParam String password)
    {
        var userOpt = authService.authenticate(username, password);

        if (userOpt.isEmpty())
        {
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED).body("Credenciales invalidas");
        }

        Map<String, Object> claims = Map.of(
                "userId", userOpt.get().getUserId()
        );

        var user = userOpt.get();

        System.out.println(user.getRoles());

        String token = jwtService.generateToken(user);

        return ResponseEntity.ok(Map.of(
                "accessToken", token,
                "tokentype", "Bearer"
        ));
    }

    @GetMapping("/me")
    public ResponseEntity<?> whoAmI() {
        String username = SecurityContextHolder
                .getContext()
                .getAuthentication()
                .getName();

        return ResponseEntity.ok(username);
    }

    @GetMapping("/admin")
    @PreAuthorize("hasRole('ADMIN')")
    public String soloAdmin() {
        return "Hola ADMIN 👑";
    }
}
