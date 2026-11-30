# Implementation examples for Java / Kotlin (Spring Boot, etc.)

## Database
```java
// NG: vulnerable to SQLi through string concatenation
String sql = "SELECT * FROM users WHERE email = '" + email + "'";

// OK: PreparedStatement
PreparedStatement stmt = conn.prepareStatement("SELECT * FROM users WHERE email = ?");
stmt.setString(1, email);

// OK: Spring Data JPA (derived query methods, bind parameters in @Query)
userRepository.findByEmail(email);

@Query("SELECT u FROM User u WHERE u.email = :email")
User findByEmailCustom(@Param("email") String email);
```
Do not hard-code connection information in `application.properties`/`application.yml`; inject it from environment variables or
Spring Cloud Config / Vault, etc. In production, add TLS options to `spring.datasource.url`.

## Input validation
- Put Bean Validation annotations (`@NotNull`, `@Size`, `@Pattern`, etc.) on DTOs and validate at the controller entry with `@Valid`.
- In Thymeleaf/JSP, use the forms that HTML-escape by default (Thymeleaf `th:text`, etc.).
- Java's standard XML parsers (`DocumentBuilderFactory`, `SAXParserFactory`, `XMLInputFactory`, etc.) have
  external entity references (DTD) enabled by default, so disable them explicitly as an XXE countermeasure.
  ```java
  DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();
  dbf.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
  dbf.setXIncludeAware(false);
  dbf.setExpandEntityReferences(false);
  ```

## Authentication and passwords
```java
PasswordEncoder encoder = new BCryptPasswordEncoder(12);
String hashed = encoder.encode(rawPassword);
boolean ok = encoder.matches(rawPassword, hashed);
```
Always use Spring Security's `PasswordEncoder`; do not implement your own hashing.

## Sessions
- With Spring Session, set `server.servlet.session.cookie.http-only=true` and `cookie.secure=true`.
- Set an appropriate session timeout with `server.servlet.session.timeout`.

## CSRF / security configuration
- CSRF protection is enabled in Spring Security's default configuration. Limit disabling it (`csrf().disable()`) to cases where
  you have confirmed that the API is stateless (JWT, etc.) and that CSRF has no impact.
- Set security headers (`X-Frame-Options`, `Content-Security-Policy`, etc.) with `HttpSecurity`.

## Secrets management
- Do not hard-code API keys or DB passwords in `application.yml`; go through environment variables or a secrets management service.
- When an environment variable is not set, do not silently fall back to a known fixed string (fail fast). In `application.yml`,
  do not make the default value (the `:`-separated default notation such as `${JWT_SECRET:known-fallback}`) a known fixed string;
  when it is not set, stop the application from starting at all (Bean initialization failure, etc.). For the reasoning in detail, see the
  "Secrets management" section of `references/lang/nodejs-typescript.md`.

## Dependencies
```bash
mvn org.owasp:dependency-check-maven:check
# or for Gradle: OWASP Dependency-Check Gradle Plugin
```

## Error handling
- Catch exceptions with `@ControllerAdvice` / `@ExceptionHandler` and return only a generic message to the client.
- Do not include stack traces in production responses (`server.error.include-stacktrace=never`).
