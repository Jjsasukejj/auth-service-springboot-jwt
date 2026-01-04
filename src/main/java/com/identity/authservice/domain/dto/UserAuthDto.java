package com.identity.authservice.domain.dto;

import com.identity.authservice.domain.enums.Role;
import lombok.AllArgsConstructor;
import lombok.Data;
import lombok.Getter;
import java.util.Set;

@Getter
@AllArgsConstructor
@Data
public class UserAuthDto {
    private Long userId;
    private String username;
    private String passwordHash;
    private boolean enabled;
    private Set<Role> roles;
}
