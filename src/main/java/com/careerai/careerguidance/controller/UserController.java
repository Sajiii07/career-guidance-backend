
package com.careerai.careerguidance.controller;

import java.util.HashMap;
import java.util.List;
import java.util.Map;

import com.careerai.careerguidance.dto.LoginRequest;
import com.careerai.careerguidance.entity.User;
import com.careerai.careerguidance.service.UserService;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpSession;

import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContext;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.web.context.HttpSessionSecurityContextRepository;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/api/users")
@CrossOrigin(origins = {
    "http://localhost:4000",
    "http://localhost:5173"
})
public class UserController {

    private static final String MESSAGE = "message";
    private static final String EMAIL = "email";

    private final UserService userService;

    public UserController(UserService userService) {
        this.userService = userService;
    }

    public record RegisterRequest(
        String name,
        String email,
        String password
    ) {}

    @PostMapping("/register")
    public ResponseEntity<Map<String, Object>> registerUser(
            @RequestBody RegisterRequest request) {

        try {
            User user = new User();
            user.setName(request.name());
            user.setEmail(request.email());
            user.setPassword(request.password());

            User savedUser = userService.registerUser(user);

            Map<String, Object> response = new HashMap<>();
            response.put(MESSAGE, "Registration successful");
            response.put("id", savedUser.getId());
            response.put("name", savedUser.getName());
            response.put(EMAIL, savedUser.getEmail());

            return ResponseEntity.status(HttpStatus.CREATED)
                    .body(response);

        } catch (IllegalArgumentException e) {
            Map<String, Object> response = new HashMap<>();
            response.put(MESSAGE, e.getMessage());

            return ResponseEntity.status(HttpStatus.CONFLICT)
                    .body(response);
        }
    }

    @PostMapping("/login")
    public ResponseEntity<Map<String, Object>> loginUser(
            @RequestBody LoginRequest request,
            HttpServletRequest httpRequest) {

        try {
            User user = userService.loginUser(
                request.email(),
                request.password()
            );

            Authentication authentication =
                UsernamePasswordAuthenticationToken.authenticated(
                    user.getEmail(),
                    null,
                    List.of()
                );

            SecurityContext context =
                SecurityContextHolder.createEmptyContext();

            context.setAuthentication(authentication);
            SecurityContextHolder.setContext(context);

            HttpSession session = httpRequest.getSession(true);

            session.setAttribute(
                HttpSessionSecurityContextRepository
                    .SPRING_SECURITY_CONTEXT_KEY,
                context
            );

            Map<String, Object> response = new HashMap<>();
            response.put(MESSAGE, "Login successful");
            response.put("id", user.getId());
            response.put("name", user.getName());
            response.put(EMAIL, user.getEmail());

            return ResponseEntity.ok(response);

        } catch (IllegalArgumentException e) {
            SecurityContextHolder.clearContext();

            Map<String, Object> response = new HashMap<>();
            response.put(MESSAGE, e.getMessage());

            return ResponseEntity.status(HttpStatus.UNAUTHORIZED)
                    .body(response);
        }
    }

    @GetMapping("/me")
    public ResponseEntity<Map<String, Object>> getCurrentUser(
            Authentication authentication) {

        if (authentication == null ||
                !authentication.isAuthenticated()) {
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED).build();
        }

        Map<String, Object> response = new HashMap<>();
        response.put(EMAIL, authentication.getName());

        return ResponseEntity.ok(response);
    }
}
