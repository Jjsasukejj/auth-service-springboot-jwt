package com.identity.authservice.service;

import com.identity.authservice.domain.dto.UserAuthDto;
import com.identity.authservice.repository.AuthStoredProcedureRepository;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.stereotype.Service;

import java.util.Optional;

@Service
public class AuthService {

    private final AuthStoredProcedureRepository authStoredProcedureRepository;
    private final BCryptPasswordEncoder bCryptPasswordEncoder;

    public AuthService(AuthStoredProcedureRepository authStoredProcedureRepository, BCryptPasswordEncoder bCryptPasswordEncoder)
    {
        this.authStoredProcedureRepository = authStoredProcedureRepository;
        this.bCryptPasswordEncoder = bCryptPasswordEncoder;
    }

    public Optional<UserAuthDto> authenticate(String username, String password)
    {
        return authStoredProcedureRepository.findUserForAuth(username)
                .filter(user -> bCryptPasswordEncoder.matches(password, user.getPasswordHash()));
    }
}
