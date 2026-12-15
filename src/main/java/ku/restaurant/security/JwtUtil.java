package ku.restaurant.security;

import io.jsonwebtoken.*;
import io.jsonwebtoken.security.Keys;
import jakarta.annotation.PostConstruct;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import javax.crypto.SecretKey;
import java.nio.charset.StandardCharsets;
import java.util.Date;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

@Component
public class JwtUtil {

    @Value("${jwt.secret}")
    private String jwtSecret;

    @Value("${jwt.expiration}")
    private int jwtExpirationMs;

    private SecretKey key;

    // Key: token -> value: username
    // Only tokens in this store are accepted, so logout can cancel a token.
    // We usually store these tokens in an in-memory database such as Redis.
    private final Map<String, String> tokenStore = new ConcurrentHashMap<>();

    // Initializes the key after the class is instantiated and
    // the jwtSecret is injected, preventing the repeated creation
    // of the key and enhancing performance
    @PostConstruct
    public void init() {
        this.key = Keys.hmacShaKeyFor(jwtSecret.getBytes(StandardCharsets.UTF_8));
    }

    // Generate JWT token
    public String generateToken(String username) {
        String token = Jwts.builder()
                .subject(username)
                .issuedAt(new Date())
                .expiration(new Date(System.currentTimeMillis() + jwtExpirationMs))
                .signWith(key, Jwts.SIG.HS256)
                .compact();
        tokenStore.put(token, username);
        return token;
    }

    // Get username from JWT token
    public String getUsernameFromToken(String token) {
        return Jwts.parser()
                .verifyWith(key).build()
                .parseSignedClaims(token)
                .getPayload().getSubject();
    }

    // Cancel a token on logout
    public void invalidateToken(String token) {
        tokenStore.remove(token);
    }

    // Validate JWT token. An invalid token throws a JwtException, which
    // is handled in GlobalExceptionHandler.
    public void validateJwtToken(String token) {
        if (token.isBlank())
            throw new MalformedJwtException("JWT claims string is empty");

        Jwts.parser()
                .verifyWith(key).build()
                .parseSignedClaims(token);

        if (!tokenStore.containsKey(token))
            throw new JwtException("JWT token is logged out or unknown");
    }
}
