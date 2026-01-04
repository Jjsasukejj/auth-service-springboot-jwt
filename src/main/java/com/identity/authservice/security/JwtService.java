package com.identity.authservice.security;

import com.identity.authservice.domain.dto.UserAuthDto;
import io.jsonwebtoken.Claims;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.security.Keys;
import jakarta.annotation.PostConstruct;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import java.nio.charset.StandardCharsets;
import javax.crypto.SecretKey;
import java.util.Date;
import java.util.Map;

@Service
public class JwtService {

    //clave secreta
    @Value("${spring.jwt.secret}")
    private String secret;

    @Value("${spring.jwt.expiration}")
    private long expirationMs;

    private SecretKey key;

    @PostConstruct
    public void init()
    {
        this.key = Keys.hmacShaKeyFor(secret.getBytes(StandardCharsets.UTF_8));
    };

    //Generar token
    public  String generateToken(UserAuthDto user)
    {
        Map<String, Object> claims = Map.of(
                "userId", user.getUserId(),
                "roles", user.getRoles().stream().map(Enum::name).toList()
        );

        return Jwts.builder()
                .setSubject(user.getUsername()) //Usuario
                .addClaims(claims) //Permisos
                .setIssuedAt(new Date())
                .setExpiration(new Date(System.currentTimeMillis() + expirationMs)) //Tiempo de expiracion de token
                .signWith(key)
                .compact();
    }

    //Validar token
    public boolean isTokenValid(String token)
    {
        try {
            Jwts.parser()
                    .verifyWith(key)
                    .build()
                    .parseSignedClaims(token);
            return true;
        } catch (Exception ex)
        {
            return false;
        }
    }

    //Extraer username
    public String extractUsername(String token)
    {
        return extractAllClaims(token).getSubject();
    }

    public Claims extractAllClaims(String token)
    {
        return Jwts.parser()
                .verifyWith(key)
                .build()
                .parseSignedClaims(token)
                .getPayload();
    }
}
