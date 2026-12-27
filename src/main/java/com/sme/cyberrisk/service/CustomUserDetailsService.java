package com.sme.cyberrisk.service;

import com.sme.cyberrisk.model.AppUser;
import com.sme.cyberrisk.repository.AppUserRepository;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.userdetails.User;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.stereotype.Service;

import java.util.List;

@Service
public class CustomUserDetailsService implements UserDetailsService {

    private final AppUserRepository userRepo;

    public CustomUserDetailsService(AppUserRepository userRepo) {
        this.userRepo = userRepo;
    }

    @Override
    public UserDetails loadUserByUsername(String username) throws UsernameNotFoundException {
        AppUser appUser = userRepo.findByUsername(username)
            .orElseThrow(() -> new UsernameNotFoundException("User not found: " + username));

        String roleName = appUser.getRole().startsWith("ROLE_") ? appUser.getRole() : "ROLE_" + appUser.getRole();

        return new User(
            appUser.getUsername(),
            appUser.getPasswordHash(),
            appUser.isEnabled(),
            true,
            true,
            true,
            List.of(new SimpleGrantedAuthority(roleName))
        );
    }
}
