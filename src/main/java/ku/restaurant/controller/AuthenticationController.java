package ku.restaurant.controller;

import com.google.api.client.googleapis.auth.oauth2.GoogleIdToken;
import com.google.api.client.googleapis.auth.oauth2.GoogleIdTokenVerifier;
import com.google.api.client.json.gson.GsonFactory;
import jakarta.servlet.http.Cookie;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import ku.restaurant.dto.GoogleAuthRequest;
import ku.restaurant.dto.LoginRequest;
import ku.restaurant.dto.SignupRequest;
import ku.restaurant.entity.User;
import ku.restaurant.security.JwtUtil;
import ku.restaurant.security.SecurityConfig;
import ku.restaurant.service.UserService;
import ku.restaurant.util.LogUtil;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.HttpHeaders;
import org.springframework.http.ResponseCookie;
import org.springframework.http.ResponseEntity;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.util.WebUtils;

import java.io.IOException;
import java.security.GeneralSecurityException;
import java.time.Instant;
import java.util.Map;

@RestController
@RequestMapping("/api/auth")
public class AuthenticationController {

    private final Logger logger = LoggerFactory.getLogger(AuthenticationController.class);

    private UserService userService;
    private AuthenticationManager authenticationManager;
    private JwtUtil jwtUtils;
    private GoogleIdTokenVerifier googleVerifier;

    @Autowired
    public AuthenticationController(UserService userService,
                                    AuthenticationManager authenticationManager,
                                    JwtUtil jwtUtils,
                                    GoogleIdTokenVerifier googleVerifier) {
        this.userService = userService;
        this.authenticationManager = authenticationManager;
        this.jwtUtils = jwtUtils;
        this.googleVerifier = googleVerifier;
    }

    @PostMapping("/login")
    public ResponseEntity<?> authenticateUser(@Valid @RequestBody LoginRequest request) {
        Authentication authentication =
                authenticationManager.authenticate(
                        new UsernamePasswordAuthenticationToken(
                                request.getUsername(),
                                request.getPassword()
                        )
                );
        UserDetails userDetails = (UserDetails) authentication.getPrincipal();
        String token = jwtUtils.generateToken(userDetails.getUsername());

        // The token is only in the cookie, never in the body
        return ResponseEntity.ok()
                .header(HttpHeaders.SET_COOKIE, createCookie(token, 60 * 60)) // 1 hour
                .body(Map.of("message", "Successfully logged in"));
    }

    @PostMapping("/google")
    public ResponseEntity<?> loginWithGoogle(@Valid @RequestBody GoogleAuthRequest request)
            throws GeneralSecurityException, IOException {
        GoogleIdToken idToken = parseGoogleToken(request.getCredential());
        if (idToken == null
                || !googleVerifier.verify(idToken)
                || !Boolean.TRUE.equals(idToken.getPayload().getEmailVerified())) {
            logger.warn("Failed Google login attempt [invalid ID token]");
            return ResponseEntity.status(401).body("Invalid token");
        }

        String email = idToken.getPayload().getEmail();
        String name = (String) idToken.getPayload().get("name");
        User user = userService.findOrCreateGoogleUser(email, name);

        // From here on it is the same as a normal login: our own JWT in the cookie
        String token = jwtUtils.generateToken(user.getUsername());
        logger.info("{} has successfully logged in with Google at {} with role {}",
                LogUtil.clean(user.getUsername()), Instant.now(), user.getRole());

        return ResponseEntity.ok()
                .header(HttpHeaders.SET_COOKIE, createCookie(token, 60 * 60)) // 1 hour
                .body(Map.of("message", "Successfully logged in using Google"));
    }

    @PostMapping("/signup")
    public ResponseEntity<String> registerUser(@Valid @RequestBody SignupRequest request) {
        userService.createUser(request);
        return ResponseEntity.ok("User registered successfully!");
    }

    // JavaScript cannot read the HttpOnly cookie, so the frontend asks here
    @GetMapping("/me")
    public ResponseEntity<?> me(HttpServletRequest request) {
        String token = extractTokenFromCookie(request);
        if (token == null)
            return ResponseEntity.status(401).body("No auth token");

        // An invalid token throws a JwtException: see GlobalExceptionHandler
        jwtUtils.validateJwtToken(token);
        String username = jwtUtils.getUsernameFromToken(token);
        return ResponseEntity.ok(userService.getUserInfo(username));
    }

    @PostMapping("/logout")
    public ResponseEntity<?> logout(HttpServletRequest request) {
        String token = extractTokenFromCookie(request);
        if (token != null)
            jwtUtils.invalidateToken(token);

        return ResponseEntity.ok()
                .header(HttpHeaders.SET_COOKIE, createCookie("", 0)) // expires immediately
                .body("Logged out");
    }

    // Returns null if the text is not a JWT at all
    private GoogleIdToken parseGoogleToken(String credential) {
        try {
            return GoogleIdToken.parse(GsonFactory.getDefaultInstance(), credential);
        } catch (IOException | IllegalArgumentException e) {
            return null;
        }
    }

    private String createCookie(String value, long maxAgeSeconds) {
        return ResponseCookie.from(SecurityConfig.AUTH_COOKIE_NAME, value)
                .httpOnly(true)         // JavaScript cannot read the cookie
                .secure(true)           // HTTPS only
                .path("/")
                .maxAge(maxAgeSeconds)
                .sameSite("Strict")     // Not sent on requests from other sites
                .build()
                .toString();
    }

    private String extractTokenFromCookie(HttpServletRequest request) {
        Cookie cookie = WebUtils.getCookie(request, SecurityConfig.AUTH_COOKIE_NAME);
        return cookie != null ? cookie.getValue() : null;
    }
}
