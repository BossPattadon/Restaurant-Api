package ku.restaurant.dto;

import jakarta.validation.constraints.NotBlank;

public class GoogleAuthRequest {

    // The ID token that Google returns to the frontend
    @NotBlank(message = "Credential is mandatory")
    private String credential;

    public String getCredential() {
        return credential;
    }

    public void setCredential(String credential) {
        this.credential = credential;
    }
}
