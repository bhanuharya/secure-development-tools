import com.auth0.jwt.JWT;
import com.auth0.jwt.algorithms.Algorithm;
import com.auth0.jwt.interfaces.DecodedJWT;
import io.jsonwebtoken.Jwts;

class JwtExamples {
    String badAuth0(String token) {
        // ruleid: scp.java.jwt.claims-read-without-signature-check
        DecodedJWT jwt = JWT.decode(token);
        return jwt.getSubject();
    }

    String badJjwt(String token) {
        // ruleid: scp.java.jwt.claims-read-without-signature-check
        return Jwts.parserBuilder().build().parseClaimsJwt(token).getBody().getSubject();
    }

    String badNoExp(String token, Algorithm alg) {
        // ruleid: scp.java.jwt.validation-check-disabled
        return JWT.require(alg).acceptExpiresAt(Long.MAX_VALUE).build().verify(token).getSubject();
    }

    void badJose4j(org.jose4j.jwt.consumer.JwtConsumerBuilder builder) {
        // ruleid: scp.java.jwt.validation-check-disabled
        builder.setSkipDefaultAudienceValidation();
    }

    String okAuth0(String token, Algorithm alg) {
        // ok: scp.java.jwt.claims-read-without-signature-check
        // ok: scp.java.jwt.validation-check-disabled
        return JWT.require(alg).withAudience("broker-api").build().verify(token).getSubject();
    }

    String okJjwt(String token, byte[] key) {
        // ok: scp.java.jwt.claims-read-without-signature-check
        return Jwts.parserBuilder().setSigningKey(key).build().parseClaimsJws(token).getBody().getSubject();
    }
}
