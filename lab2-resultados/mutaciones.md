## Verificación por mutación: cada prueba debe fallar sin su control

| Control quitado | Prueba | Resultado |
|---|---|---|
| Autorización: regla hasAuthority(WEBGOAT_ADMIN) y @PreAuthorize | `autorizacionUsuarioSinRolAdminRecibe403` | ✅ La prueba falló, como se esperaba (expected:<403> but was:<200>) |
| Autenticación: /service/admin/** pasa a permitAll y sin @PreAuthorize | `autenticacionPeticionAnonimaSeRedirigeAlLogin` | ✅ La prueba falló, como se esperaba (expected:<REDIRECTION> but was:<SUCCESSFUL>) |
| Validación: sin @Pattern en el nombre de usuario | `validacionNombreConCaracteresNoPermitidosRecibe400` | ✅ La prueba falló, como se esperaba (expected:<400> but was:<404>) |
| Manejo de errores: sin el try/catch que devuelve 404 | `manejoErroresUsuarioInexistenteRecibe404SinDetalles` | ✅ La prueba falló, como se esperaba (expected:<404> but was:<302>) |
