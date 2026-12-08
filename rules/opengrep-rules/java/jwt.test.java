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

    String okReadKidThenVerify(String token) {
        // ok: scp.java.jwt.claims-read-without-signature-check
        String kid = JWT.decode(token).getKeyId();
        Algorithm alg = lookupAlg(kid);
        return JWT.require(alg).build().verify(token).getSubject();
    }

    String okVerifyThenDecode(String token, com.auth0.jwt.JWTVerifier verifier) {
        verifier.verify(token);
        // ok: scp.java.jwt.claims-read-without-signature-check
        DecodedJWT jwt = JWT.decode(token);
        return jwt.getSubject();
    }

    String okReadKidOnly(String token) {
        // ok: scp.java.jwt.claims-read-without-signature-check
        return JWT.decode(token).getKeyId();
    }

    String okReadIssuerThenVerify(String token) {
        // ok: scp.java.jwt.claims-read-without-signature-check
        DecodedJWT unverified = JWT.decode(token);
        Algorithm alg = lookupAlg(unverified.getIssuer());
        DecodedJWT verified = JWT.require(alg).build().verify(token);
        return verified.getSubject();
    }

    Algorithm lookupAlg(String kid) {
        return null;
    }
}
