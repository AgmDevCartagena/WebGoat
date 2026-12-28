/*
 * SPDX-FileCopyrightText: Copyright © 2026 WebGoat authors
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
package org.owasp.webgoat.container.users;

import static org.assertj.core.api.Assertions.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.emptyString;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.anonymous;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.user;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.owasp.webgoat.container.plugins.LessonTest;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.security.test.web.servlet.setup.SecurityMockMvcConfigurers;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;

/**
 * Negative tests for {@code POST /service/admin/users/{username}/reset-password}.
 *
 * <p>The tests run against the real Spring Security configuration ({@code WebSecurityConfig}), so
 * each one fails when the control it checks is removed:
 *
 * <ul>
 *   <li>Authorization: the {@code WEBGOAT_ADMIN} rule in the filter chain and the {@code
 *       PreAuthorize} annotation on the endpoint.
 *   <li>Authentication: the filter chain only lets authenticated users reach the endpoint.
 *   <li>Input validation: the {@code Pattern} constraint on the username path variable.
 *   <li>Error handling: the try/catch that turns an unknown user into an empty 404.
 * </ul>
 */
@DisplayName("Pruebas negativas de POST /service/admin/users/{username}/reset-password")
class AdminResetPasswordNegativeTest extends LessonTest {

  private static final String URL = "/service/admin/users/{username}/reset-password";
  private static final String TARGET = "negtest-target";
  private static final String ORIGINAL_PASSWORD = "original";

  @Autowired private UserRepository userRepository;

  private WebGoatUser admin;
  private WebGoatUser regularUser;

  @BeforeEach
  void setUp() {
    mockMvc =
        MockMvcBuilders.webAppContextSetup(wac)
            .apply(SecurityMockMvcConfigurers.springSecurity())
            .build();
    userRepository.save(new WebGoatUser(TARGET, ORIGINAL_PASSWORD));
    admin = new WebGoatUser("negtest-admin", "adminpass", WebGoatUser.ROLE_ADMIN);
    regularUser = new WebGoatUser("negtest-user", "userpass", WebGoatUser.ROLE_USER);
  }

  @AfterEach
  void tearDown() {
    userRepository.deleteById(TARGET);
  }

  @Test
  @DisplayName("Caso de control: el administrador sí puede restablecer la contraseña")
  void controlAdministradorRestableceLaContrasena() throws Exception {
    mockMvc
        .perform(post(URL, TARGET).with(user(admin)))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.username").value(TARGET));

    assertThat(userRepository.findByUsername(TARGET).getPassword()).isNotEqualTo(ORIGINAL_PASSWORD);
  }

  @Test
  @DisplayName("Autorización: un usuario sin rol de administrador recibe 403")
  void autorizacionUsuarioSinRolAdminRecibe403() throws Exception {
    mockMvc.perform(post(URL, TARGET).with(user(regularUser))).andExpect(status().isForbidden());

    assertPasswordUnchanged();
  }

  @Test
  @DisplayName("Autenticación: una petición anónima se redirige al login")
  void autenticacionPeticionAnonimaSeRedirigeAlLogin() throws Exception {
    mockMvc
        .perform(post(URL, TARGET).with(anonymous()))
        .andExpect(status().is3xxRedirection())
        .andExpect(header().string("Location", containsString("/login")));

    assertPasswordUnchanged();
  }

  @Test
  @DisplayName("Validación de entradas: un nombre con caracteres no permitidos se rechaza con 400")
  void validacionNombreConCaracteresNoPermitidosRecibe400() throws Exception {
    mockMvc
        .perform(post(URL, "x\" OR \"1\"=\"1").with(user(admin)))
        .andExpect(status().isBadRequest());
  }

  @Test
  @DisplayName("Manejo de errores: un usuario inexistente da 404 sin exponer detalles internos")
  void manejoErroresUsuarioInexistenteRecibe404SinDetalles() throws Exception {
    mockMvc
        .perform(post(URL, "usuario-inexistente").with(user(admin)))
        .andExpect(status().isNotFound())
        .andExpect(content().string(emptyString()));
  }

  private void assertPasswordUnchanged() {
    assertThat(userRepository.findByUsername(TARGET).getPassword()).isEqualTo(ORIGINAL_PASSWORD);
  }
}
