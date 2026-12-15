package ku.restaurant.controller;

import io.jsonwebtoken.ExpiredJwtException;
import io.jsonwebtoken.JwtException;
import io.jsonwebtoken.MalformedJwtException;
import io.jsonwebtoken.UnsupportedJwtException;
import io.jsonwebtoken.security.SecurityException;
import jakarta.persistence.EntityExistsException;
import jakarta.persistence.EntityNotFoundException;
import ku.restaurant.util.LogUtil;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.data.core.PropertyReferenceException;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.http.converter.HttpMessageNotReadableException;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.web.bind.MethodArgumentNotValidException;
import org.springframework.web.bind.annotation.ControllerAdvice;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.method.annotation.HandlerMethodValidationException;
import org.springframework.web.method.annotation.MethodArgumentTypeMismatchException;

import java.util.HashMap;
import java.util.Map;

@ControllerAdvice
public class GlobalExceptionHandler {

    private final Logger logger = LoggerFactory.getLogger(GlobalExceptionHandler.class);

    // ----- Input errors -----

    // Thrown by @Valid
    @ExceptionHandler(MethodArgumentNotValidException.class)
    public ResponseEntity<Map<String, String>> handleValidationExceptions(
            MethodArgumentNotValidException ex) {
        Map<String, String> errors = new HashMap<>();
        ex.getBindingResult().getFieldErrors().forEach(error ->
                errors.put(error.getField(), error.getDefaultMessage()));
        logger.error("JSON Input Error: {}", errors);
        return new ResponseEntity<>(errors, HttpStatus.BAD_REQUEST);
    }

    // Missing body, malformed JSON or a wrong type in the JSON
    @ExceptionHandler(HttpMessageNotReadableException.class)
    public ResponseEntity<String> handleUnreadableBodyExceptions(
            HttpMessageNotReadableException ex) {
        logger.error("Malformed request body: {}", LogUtil.clean(ex.getMessage()));
        return new ResponseEntity<>("Malformed request body", HttpStatus.BAD_REQUEST);
    }

    // For example, a path id that is not a UUID
    @ExceptionHandler(MethodArgumentTypeMismatchException.class)
    public ResponseEntity<String> handleTypeMismatchExceptions(
            MethodArgumentTypeMismatchException ex) {
        logger.error("Invalid request value: {}", LogUtil.clean(ex.getMessage()));
        return new ResponseEntity<>("Invalid value for " + ex.getName(), HttpStatus.BAD_REQUEST);
    }

    // Thrown by @Min and @Max on request parameters
    @ExceptionHandler(HandlerMethodValidationException.class)
    public ResponseEntity<Map<String, String>> handleParameterValidationExceptions(
            HandlerMethodValidationException ex) {
        Map<String, String> errors = new HashMap<>();
        ex.getParameterValidationResults().forEach(result ->
                result.getResolvableErrors().forEach(error ->
                        errors.put(result.getMethodParameter().getParameterName(),
                                error.getDefaultMessage())));
        logger.error("Request Parameter Error: {}", errors);
        return new ResponseEntity<>(errors, HttpStatus.BAD_REQUEST);
    }

    // sortBy is not a field of the entity
    @ExceptionHandler(PropertyReferenceException.class)
    public ResponseEntity<String> handlePropertyReferenceExceptions(
            PropertyReferenceException ex) {
        logger.error("Invalid sort field: {}", LogUtil.clean(ex.getMessage()));
        return new ResponseEntity<>("Invalid value for sortBy", HttpStatus.BAD_REQUEST);
    }

    // ----- Entity errors -----

    @ExceptionHandler(EntityNotFoundException.class)
    public ResponseEntity<String> handleEntityNotFoundExceptions(
            EntityNotFoundException ex) {
        logger.error("Entity not found: {}", LogUtil.clean(ex.getMessage()));
        return new ResponseEntity<>(ex.getMessage(), HttpStatus.NOT_FOUND);
    }

    @ExceptionHandler(EntityExistsException.class)
    public ResponseEntity<String> handleEntityExistsExceptions(
            EntityExistsException ex) {
        logger.error("Entity already exists: {}", LogUtil.clean(ex.getMessage()));
        return new ResponseEntity<>(ex.getMessage(), HttpStatus.BAD_REQUEST);
    }

    // ----- Authentication errors -----

    // Thrown by AuthenticationManager during login.
    // AuthenticationEventListener already logs it.
    @ExceptionHandler(BadCredentialsException.class)
    public ResponseEntity<String> handleBadCredentialsExceptions(
            BadCredentialsException ex) {
        return new ResponseEntity<>(ex.getMessage(), HttpStatus.UNAUTHORIZED);
    }

    // The JWT is valid but its user no longer exists
    @ExceptionHandler(UsernameNotFoundException.class)
    public ResponseEntity<String> handleUsernameNotFoundExceptions(
            UsernameNotFoundException ex) {
        logger.warn("JWT rejected: {}", LogUtil.clean(ex.getMessage()));
        return new ResponseEntity<>("User not found", HttpStatus.UNAUTHORIZED);
    }

    // The JWT exceptions below come from JwtUtil through JwtCookieAuthFilter

    @ExceptionHandler(SecurityException.class)
    public ResponseEntity<String> handleJwtSignatureExceptions(SecurityException ex) {
        logger.warn("JWT rejected: {}", LogUtil.clean(ex.getMessage()));
        return new ResponseEntity<>("Invalid JWT signature", HttpStatus.UNAUTHORIZED);
    }

    @ExceptionHandler(ExpiredJwtException.class)
    public ResponseEntity<String> handleExpiredJwtExceptions(ExpiredJwtException ex) {
        logger.warn("JWT rejected: {}", LogUtil.clean(ex.getMessage()));
        return new ResponseEntity<>("JWT token is expired", HttpStatus.UNAUTHORIZED);
    }

    @ExceptionHandler(UnsupportedJwtException.class)
    public ResponseEntity<String> handleUnsupportedJwtExceptions(UnsupportedJwtException ex) {
        logger.warn("JWT rejected: {}", LogUtil.clean(ex.getMessage()));
        return new ResponseEntity<>("JWT token is unsupported", HttpStatus.UNAUTHORIZED);
    }

    // Malformed tokens and any other JWT problem
    @ExceptionHandler({MalformedJwtException.class, JwtException.class})
    public ResponseEntity<String> handleInvalidJwtExceptions(JwtException ex) {
        logger.warn("JWT rejected: {}", LogUtil.clean(ex.getMessage()));
        return new ResponseEntity<>("Invalid JWT token", HttpStatus.UNAUTHORIZED);
    }
}
