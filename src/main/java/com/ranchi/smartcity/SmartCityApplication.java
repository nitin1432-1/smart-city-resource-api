package com.ranchi.smartcity;

import io.jsonwebtoken.Claims;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.SignatureAlgorithm;
import io.jsonwebtoken.io.Decoders;
import io.jsonwebtoken.security.Keys;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.Lazy;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.config.annotation.web.configurers.AbstractHttpConfigurer;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.core.userdetails.User;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.provisioning.InMemoryUserDetailsManager;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.UsernamePasswordAuthenticationFilter;
import org.springframework.stereotype.Component;
import org.springframework.stereotype.Service;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.security.Key;
import java.util.*;
import java.util.concurrent.ConcurrentHashMap;

@SpringBootApplication
public class SmartCityApplication {

    public static void main(String[] args) {
        SpringApplication.run(SmartCityApplication.class, args);
    }

    // --- MOVED HERE TO FIX CIRCULAR DEPENDENCY ---
    @Bean
    public UserDetailsService userDetailsService() {
        UserDetails admin = User.withUsername("admin")
                .password("{noop}admin123")
                .roles("ADMIN")
                .build();
        UserDetails user = User.withUsername("officer")
                .password("{noop}user123")
                .roles("USER")
                .build();
        return new InMemoryUserDetailsManager(admin, user);
    }
}

// --- 1. DOMAIN MODELS ---

class AuthRequest {
    private String username;
    private String password;

    public AuthRequest() {}

    public String getUsername() { return username; }
    public void setUsername(String username) { this.username = username; }
    public String getPassword() { return password; }
    public void setPassword(String password) { this.password = password; }
}

class AuthResponse {
    private String token;

    public AuthResponse() {}
    public AuthResponse(String token) { this.token = token; }

    public String getToken() { return token; }
    public void setToken(String token) { this.token = token; }
}

class WaterZone {
    private String zoneId;
    private String sourceName;
    private double currentLevelLiters;
    private double capacityLiters;
    private boolean criticalStatus;

    public WaterZone() {}

    public WaterZone(String zoneId, String sourceName, double currentLevelLiters, double capacityLiters, boolean criticalStatus) {
        this.zoneId = zoneId;
        this.sourceName = sourceName;
        this.currentLevelLiters = currentLevelLiters;
        this.capacityLiters = capacityLiters;
        this.criticalStatus = criticalStatus;
    }

    public String getZoneId() { return zoneId; }
    public void setZoneId(String zoneId) { this.zoneId = zoneId; }

    public String getSourceName() { return sourceName; }
    public void setSourceName(String sourceName) { this.sourceName = sourceName; }

    public double getCurrentLevelLiters() { return currentLevelLiters; }
    public void setCurrentLevelLiters(double currentLevelLiters) { this.currentLevelLiters = currentLevelLiters; }

    public double getCapacityLiters() { return capacityLiters; }
    public void setCapacityLiters(double capacityLiters) { this.capacityLiters = capacityLiters; }

    public boolean isCriticalStatus() { return criticalStatus; }
    public void setCriticalStatus(boolean criticalStatus) { this.criticalStatus = criticalStatus; }
}

class AllocationRequest {
    private String targetZoneId;
    private double amountLiters;

    public AllocationRequest() {}

    public String getTargetZoneId() { return targetZoneId; }
    public void setTargetZoneId(String targetZoneId) { this.targetZoneId = targetZoneId; }

    public double getAmountLiters() { return amountLiters; }
    public void setAmountLiters(double amountLiters) { this.amountLiters = amountLiters; }
}

// --- 2. JWT UTILITY SERVICE ---

@Component
class JwtUtil {
    private static final String SECRET = "5367566B59703373367639792F423F4528482B4D6251655468576D5A71347437";

    public String generateToken(String username, String role) {
        Map<String, Object> claims = new HashMap<>();
        claims.put("role", role);
        return createToken(claims, username);
    }

    private String createToken(Map<String, Object> claims, String subject) {
        return Jwts.builder()
                .setClaims(claims)
                .setSubject(subject)
                .setIssuedAt(new Date(System.currentTimeMillis()))
                .setExpiration(new Date(System.currentTimeMillis() + 1000 * 60 * 60 * 10))
                .signWith(getSignKey(), SignatureAlgorithm.HS256)
                .compact();
    }

    private Key getSignKey() {
        byte[] keyBytes = Decoders.BASE64.decode(SECRET);
        return Keys.hmacShaKeyFor(keyBytes);
    }

    public boolean validateToken(String token, UserDetails userDetails) {
        final String username = extractUsername(token);
        return (username.equals(userDetails.getUsername()) && !isTokenExpired(token));
    }

    public String extractUsername(String token) {
        return extractClaim(token, Claims::getSubject);
    }

    public String extractRole(String token) {
        return extractAllClaims(token).get("role", String.class);
    }

    public <T> T extractClaim(String token, java.util.function.Function<Claims, T> claimsResolver) {
        final Claims claims = extractAllClaims(token);
        return claimsResolver.apply(claims);
    }

    private Claims extractAllClaims(String token) {
        return Jwts.parserBuilder().setSigningKey(getSignKey()).build().parseClaimsJws(token).getBody();
    }

    private boolean isTokenExpired(String token) {
        return extractClaim(token, Claims::getExpiration).before(new Date());
    }
}

// --- 3. SECURITY CONFIGURATION & FILTER ---

@Component
class JwtAuthFilter extends OncePerRequestFilter {

    private final JwtUtil jwtUtil;
    private final UserDetailsService userDetailsService;

    public JwtAuthFilter(JwtUtil jwtUtil, UserDetailsService userDetailsService) {
        this.jwtUtil = jwtUtil;
        this.userDetailsService = userDetailsService;
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain filterChain)
            throws ServletException, IOException {
        String authHeader = request.getHeader("Authorization");
        String token = null;
        String username = null;

        if (authHeader != null && authHeader.startsWith("Bearer ")) {
            token = authHeader.substring(7);
            try {
                username = jwtUtil.extractUsername(token);
            } catch (Exception e) {
            }
        }

        if (username != null && SecurityContextHolder.getContext().getAuthentication() == null) {
            UserDetails userDetails = userDetailsService.loadUserByUsername(username);
            if (jwtUtil.validateToken(token, userDetails)) {
                String role = jwtUtil.extractRole(token);
                List<SimpleGrantedAuthority> authorities = Collections.singletonList(new SimpleGrantedAuthority(role));

                UsernamePasswordAuthenticationToken authToken = new UsernamePasswordAuthenticationToken(
                        userDetails, null, authorities
                );
                SecurityContextHolder.getContext().setAuthentication(authToken);
            }
        }
        filterChain.doFilter(request, response);
    }
}

@Configuration
@EnableWebSecurity
class SecurityConfig {

    private final JwtAuthFilter authFilter;

    public SecurityConfig(JwtAuthFilter authFilter) {
        this.authFilter = authFilter;
    }

    // UserDetailsService REMOVED from here to fix bug

    @Bean
    public SecurityFilterChain securityFilterChain(HttpSecurity http) throws Exception {
        return http
                .csrf(AbstractHttpConfigurer::disable)
                .authorizeHttpRequests(auth -> auth
                        .requestMatchers("/api/auth/**").permitAll()
                        .requestMatchers("/api/admin/**").hasRole("ADMIN")
                        .anyRequest().authenticated()
                )
                .sessionManagement(sess -> sess.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
                .addFilterBefore(authFilter, UsernamePasswordAuthenticationFilter.class)
                .build();
    }
}

// --- 4. BUSINESS LOGIC & CONTROLLERS ---

@Service
class WaterDistributionService {
    private final Map<String, WaterZone> zoneDatabase = new ConcurrentHashMap<>();

    public WaterDistributionService() {
        zoneDatabase.put("Kanke", new WaterZone("Kanke", "Kanke Dam", 50000, 100000, false));
        zoneDatabase.put("Dhurwa", new WaterZone("Dhurwa", "Dhurwa Dam", 80000, 150000, false));
        zoneDatabase.put("Doranda", new WaterZone("Doranda", "Hinoo River", 10000, 60000, true));
    }

    public List<WaterZone> getAllZones() {
        return new ArrayList<>(zoneDatabase.values());
    }

    public WaterZone allocateResource(String zoneId, double amount) {
        WaterZone zone = zoneDatabase.get(zoneId);
        if (zone == null) throw new RuntimeException("Zone not found: " + zoneId);
        double newLevel = Math.min(zone.getCurrentLevelLiters() + amount, zone.getCapacityLiters());
        zone.setCurrentLevelLiters(newLevel);
        if ((newLevel / zone.getCapacityLiters()) > 0.30) zone.setCriticalStatus(false);
        zoneDatabase.put(zoneId, zone);
        return zone;
    }
}

@RestController
@RequestMapping("/api")
class MainController {
    private final JwtUtil jwtUtil;
    private final UserDetailsService userDetailsService;
    private final WaterDistributionService waterService;

    public MainController(JwtUtil jwtUtil, UserDetailsService userDetailsService, WaterDistributionService waterService) {
        this.jwtUtil = jwtUtil;
        this.userDetailsService = userDetailsService;
        this.waterService = waterService;
    }

    @PostMapping("/auth/login")
    public ResponseEntity<AuthResponse> login(@RequestBody AuthRequest authRequest) {
        UserDetails user = userDetailsService.loadUserByUsername(authRequest.getUsername());
        if (user.getPassword().equals("{noop}" + authRequest.getPassword())) {
            String role = user.getAuthorities().stream().map(a -> "ROLE_" + a.getAuthority()).findFirst().orElse("ROLE_USER");
            if(role.equals("ROLE_ROLE_ADMIN")) role = "ROLE_ADMIN";
            if(role.equals("ROLE_ROLE_USER")) role = "ROLE_USER";
            return ResponseEntity.ok(new AuthResponse(jwtUtil.generateToken(user.getUsername(), role)));
        }
        return ResponseEntity.status(HttpStatus.UNAUTHORIZED).build();
    }

    @GetMapping("/water/levels")
    public ResponseEntity<List<WaterZone>> getWaterLevels() {
        return ResponseEntity.ok(waterService.getAllZones());
    }

    @PostMapping("/admin/allocate")
    public ResponseEntity<?> allocateWater(@RequestBody AllocationRequest request) {
        return ResponseEntity.ok(waterService.allocateResource(request.getTargetZoneId(), request.getAmountLiters()));
    }
}