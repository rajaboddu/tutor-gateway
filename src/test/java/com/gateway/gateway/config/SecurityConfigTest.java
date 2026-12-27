package com.gateway.gateway.config;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.reactive.WebFluxTest;
import org.springframework.context.annotation.Import;
import org.springframework.http.HttpHeaders;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.web.reactive.server.WebTestClient;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RestController;

@WebFluxTest(controllers = SecurityConfigTest.TestController.class)
@Import({ SecurityConfig.class, SecurityConfigTest.TestController.class })
@TestPropertySource(properties = {
		"gateway.security.username=testuser",
		"gateway.security.password=testpass",
		"gateway.security.public-paths=/actuator/health,/actuator/info",
		"spring.cloud.config.enabled=false",
		"eureka.client.enabled=false"
})
class SecurityConfigTest {

	@Autowired
	private WebTestClient webTestClient;

	@Test
	void unauthenticatedRequestReturns401WithBasicChallenge() {
		webTestClient.get()
				.uri("/profileV1/test")
				.exchange()
				.expectStatus().isUnauthorized()
				.expectHeader().valueMatches(HttpHeaders.WWW_AUTHENTICATE, "^Basic .*");
	}

	@Test
	void invalidCredentialsReturn401() {
		webTestClient.get()
				.uri("/profileV1/test")
				.headers(headers -> headers.setBasicAuth("testuser", "wrongpass"))
				.exchange()
				.expectStatus().isUnauthorized();
	}

	@Test
	void validCredentialsAllowGetAndPost() {
		webTestClient.get()
				.uri("/profileV1/test")
				.headers(headers -> headers.setBasicAuth("testuser", "testpass"))
				.exchange()
				.expectStatus().isOk()
				.expectBody(String.class).isEqualTo("ok-get");

		webTestClient.post()
				.uri("/profileV1/test")
				.headers(headers -> headers.setBasicAuth("testuser", "testpass"))
				.exchange()
				.expectStatus().isOk()
				.expectBody(String.class).isEqualTo("ok-post");
	}

	@Test
	void optionsPreflightIsPermittedWithoutAuth() {
		webTestClient.options()
				.uri("/profileV1/test")
				.exchange()
				.expectStatus().isOk();
	}

	@Test
	void publicPathIsPermittedWithoutAuth() {
		webTestClient.get()
				.uri("/actuator/health")
				.exchange()
				.expectStatus().isOk()
				.expectBody(String.class).isEqualTo("UP");
	}

	@RestController
	static class TestController {

		@GetMapping("/profileV1/test")
		String getProfile() {
			return "ok-get";
		}

		@PostMapping("/profileV1/test")
		String postProfile() {
			return "ok-post";
		}

		@GetMapping("/actuator/health")
		String health() {
			return "UP";
		}

	}

}
