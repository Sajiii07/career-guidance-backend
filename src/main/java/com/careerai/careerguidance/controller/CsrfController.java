package com.careerai.careerguidance.controller;

import org.springframework.security.web.csrf.CsrfToken;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class CsrfController {

    @GetMapping("/api/csrf")
    public void getCsrfToken(CsrfToken csrfToken) {
        csrfToken.getToken();
    }
}