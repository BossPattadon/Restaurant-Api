package ku.restaurant.service;

import jakarta.persistence.EntityExistsException;
import ku.restaurant.dto.SignupRequest;
import ku.restaurant.dto.UserInfoResponse;
import ku.restaurant.entity.User;
import ku.restaurant.repository.UserRepository;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;

import java.time.Instant;
import java.util.UUID;

@Service
public class UserService {

    private static final String LOCAL = "local";
    private static final String GOOGLE = "google";

    private UserRepository userRepository;
    private PasswordEncoder encoder;

    @Autowired
    public UserService(UserRepository userRepository,
                       PasswordEncoder encoder) {
        this.userRepository = userRepository;
        this.encoder = encoder;
    }

    public boolean userExists(String username) {
        return userRepository.existsByUsername(username);
    }

    public UserInfoResponse getUserInfo(String username) {
        User user = userRepository.findByUsername(username);
        if (user == null)
            throw new UsernameNotFoundException("User Not Found with username: " + username);

        return new UserInfoResponse(user.getUsername(), user.getRole());
    }

    public void createUser(SignupRequest request) {
        if (userExists(request.getUsername()))
            throw new EntityExistsException("Error: Username is already taken!");

        User dao = new User();
        dao.setUsername(request.getUsername());
        dao.setPassword(encoder.encode(request.getPassword()));
        dao.setName(request.getName());
        dao.setRole("ROLE_USER");
        dao.setProvider(LOCAL);
        dao.setCreatedAt(Instant.now());
        userRepository.save(dao);
    }

    // The email is the username. The first login also creates the user.
    public User findOrCreateGoogleUser(String email, String name) {
        User user = userRepository.findByUsername(email);
        if (user == null) {
            User dao = new User();
            dao.setUsername(email);
            dao.setName(name);
            // Nobody knows this password, so /login never works for this user.
            // A fixed text here would let anyone log in with it.
            dao.setPassword(encoder.encode(UUID.randomUUID().toString()));
            dao.setRole("ROLE_USER");
            dao.setProvider(GOOGLE);
            dao.setCreatedAt(Instant.now());
            return userRepository.save(dao);
        }

        // /signup does not check who owns an email, so a local account with
        // this username may belong to someone else. Do not share it.
        if (!GOOGLE.equals(user.getProvider()))
            throw new EntityExistsException("Error: Username is already taken!");

        return user;
    }
}
