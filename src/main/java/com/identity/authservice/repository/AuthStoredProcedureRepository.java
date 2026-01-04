package com.identity.authservice.repository;

import com.identity.authservice.domain.dto.UserAuthDto;
import com.identity.authservice.domain.enums.Role;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Repository;
import java.util.Optional;
import java.util.Set;

@Repository
public class AuthStoredProcedureRepository {
    private final JdbcTemplate jdbcTemplate;

    public AuthStoredProcedureRepository(JdbcTemplate jdbcTemplate)
    {
        this.jdbcTemplate = jdbcTemplate;
    }

    public  Optional<UserAuthDto> findUserForAuth(String username)
    {
        return jdbcTemplate.query(
                "SELECT * FROM sp_get_user_for_auth(?)",
                new Object[]{username},
                rs -> {

                    if (!rs.next()) {
                        return Optional.empty();
                    }

                    Long userId = rs.getLong("user_id");
                    String userName = rs.getString("username");
                    String password = rs.getString("password");
                    boolean enabled = rs.getBoolean("enabled");

                    Set<Role> roles = new java.util.HashSet<>();
                    roles.add(Role.valueOf(rs.getString("role")));

                    // Leer roles adicionales
                    while (rs.next()) {
                        roles.add(Role.valueOf(rs.getString("role")));
                    }

                    return Optional.of(
                            new UserAuthDto(
                                    userId,
                                    userName,
                                    password,
                                    enabled,
                                    roles
                            )
                    );
                }
        );
    }
}
