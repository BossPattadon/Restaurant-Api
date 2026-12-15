package ku.restaurant.listener;

import jakarta.servlet.DispatcherType;
import jakarta.servlet.http.HttpServletRequest;
import ku.restaurant.util.LogUtil;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.context.event.EventListener;
import org.springframework.security.authorization.event.AuthorizationDeniedEvent;
import org.springframework.security.core.Authentication;
import org.springframework.stereotype.Component;

@Component
public class AuthorizationEventListener {

    private final Logger logger =
            LoggerFactory.getLogger(AuthorizationEventListener.class);

    // Published by Spring Security when the rules in SecurityConfig deny a request
    @EventListener
    public void onDenied(AuthorizationDeniedEvent<?> event) {
        if (!(event.getObject() instanceof HttpServletRequest request))
            return;

        // The internal forward to /error is checked too: do not log it twice
        if (request.getDispatcherType() == DispatcherType.ERROR)
            return;

        Authentication auth = event.getAuthentication().get();
        logger.warn("Access denied: {} with roles {} tried {} {}",
                LogUtil.clean(auth.getName()), auth.getAuthorities(),
                request.getMethod(), request.getRequestURI());
    }
}
