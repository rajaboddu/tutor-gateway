package com.gateway.gateway.config;

import java.util.Arrays;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.HttpMethod;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.web.reactive.EnableWebFluxSecurity;
import org.springframework.security.config.web.server.ServerHttpSecurity;
import org.springframework.security.core.userdetails.MapReactiveUserDetailsService;
import org.springframework.security.core.userdetails.User;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.web.server.SecurityWebFilterChain;
import org.springframework.security.web.server.context.NoOpServerSecurityContextRepository;

@Configuration
@EnableWebFluxSecurity
public class SecurityConfig {

	@Bean
	public SecurityWebFilterChain securityWebFilterChain(
			ServerHttpSecurity http,
			@Value("${gateway.security.public-paths:/actuator/health,/actuator/info}") String[] publicPaths) {
		String[] sanitizedPublicPaths = Arrays.stream(publicPaths)
				.map(String::trim)
				.filter(path -> !path.isEmpty())
				.toArray(String[]::new);

		return http
				.csrf(ServerHttpSecurity.CsrfSpec::disable)
				.formLogin(ServerHttpSecurity.FormLoginSpec::disable)
				.logout(ServerHttpSecurity.LogoutSpec::disable)
				.securityContextRepository(NoOpServerSecurityContextRepository.getInstance())
				.authorizeExchange(exchanges -> {
					exchanges.pathMatchers(HttpMethod.OPTIONS, "/**").permitAll();
					if (sanitizedPublicPaths.length > 0) {
						exchanges.pathMatchers(sanitizedPublicPaths).permitAll();
					}
					exchanges.anyExchange().authenticated();
				})
				.httpBasic(Customizer.withDefaults())
				.build();
	}

	@Bean
	public MapReactiveUserDetailsService userDetailsService(
			PasswordEncoder passwordEncoder,
			@Value("${gateway.security.username}") String username,
			@Value("${gateway.security.password}") String password) {
		UserDetails user = User.builder()
				.username(username)
				.password(passwordEncoder.encode(password))
				.roles("USER")
				.build();
		return new MapReactiveUserDetailsService(user);
	}

	@Bean
	public PasswordEncoder passwordEncoder() {
		return new BCryptPasswordEncoder();
	}

}
