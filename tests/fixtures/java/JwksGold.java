// Nimbus JOSE+JWT reference: a JWKS, ID tokens signed against it, and for each
// token the keys Nimbus selects (JWKMatcher.forJWSHeader) and whether one of
// them verifies the signature. Private keys are made fresh and never written.
// Run through run.sh.

import com.nimbusds.jose.*;
import com.nimbusds.jose.crypto.*;
import com.nimbusds.jose.jwk.*;
import com.nimbusds.jose.jwk.gen.*;
import com.nimbusds.jose.util.Base64URL;
import com.nimbusds.jose.util.JSONObjectUtils;
import java.nio.charset.StandardCharsets;
import java.security.*;
import java.security.spec.X509EncodedKeySpec;
import java.util.*;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

public class JwksGold {
    static final long NOW = 1_800_000_000L;
    static final String CLAIMS = "{\"iss\":\"https://idp.example\",\"aud\":\"app\",\"sub\":\"user\","
        + "\"nonce\":\"n1\",\"iat\":" + (NOW - 10) + ",\"exp\":" + (NOW + 3600) + "}";
    static final byte[] ED_SPKI = hex("302a300506032b6570032100");
    static final byte[] X_SPKI = hex("302a300506032b656e032100");

    static byte[] hex(String s) {
        byte[] out = new byte[s.length() / 2];
        for (int i = 0; i < out.length; i++)
            out[i] = (byte) Integer.parseInt(s.substring(2 * i, 2 * i + 2), 16);
        return out;
    }

    static byte[] tail32(byte[] spki) {
        return Arrays.copyOfRange(spki, spki.length - 32, spki.length);
    }

    static String b64(byte[] b) { return Base64URL.encode(b).toString(); }

    static String b64(String s) { return b64(s.getBytes(StandardCharsets.UTF_8)); }

    // Header with alg (and kid), as Nimbus would write it.
    static String header(String alg, String kid) {
        return kid == null ? "{\"alg\":\"" + alg + "\"}"
                           : "{\"alg\":\"" + alg + "\",\"kid\":\"" + kid + "\"}";
    }

    static String nimbusToken(JWSAlgorithm alg, String kid, JWSSigner signer) throws Exception {
        JWSHeader.Builder h = new JWSHeader.Builder(alg);
        if (kid != null) h.keyID(kid);
        JWSObject jws = new JWSObject(h.build(), new Payload(CLAIMS));
        jws.sign(signer);
        return jws.serialize();
    }

    static String edToken(String kid, PrivateKey sk) throws Exception {
        String input = b64(header("EdDSA", kid)) + "." + b64(CLAIMS);
        Signature s = Signature.getInstance("Ed25519");
        s.initSign(sk);
        s.update(input.getBytes(StandardCharsets.US_ASCII));
        return input + "." + b64(s.sign());
    }

    static String hmacToken(String kid, byte[] secret) throws Exception {
        String input = b64(header("HS256", kid)) + "." + b64(CLAIMS);
        Mac m = Mac.getInstance("HmacSHA256");
        m.init(new SecretKeySpec(secret, "HmacSHA256"));
        return input + "." + b64(m.doFinal(input.getBytes(StandardCharsets.US_ASCII)));
    }

    static boolean verifies(JWSObject jws, JWK key) {
        try {
            if (key instanceof RSAKey k) return jws.verify(new RSASSAVerifier(k));
            if (key instanceof ECKey k) return jws.verify(new ECDSAVerifier(k));
            if (key instanceof OctetKeyPair k && Curve.Ed25519.equals(k.getCurve())) {
                byte[] spki = new byte[44];
                System.arraycopy(ED_SPKI, 0, spki, 0, 12);
                System.arraycopy(k.getX().decode(), 0, spki, 12, 32);
                PublicKey pk = KeyFactory.getInstance("Ed25519")
                    .generatePublic(new X509EncodedKeySpec(spki));
                Signature s = Signature.getInstance("Ed25519");
                s.initVerify(pk);
                s.update(jws.getSigningInput());
                return s.verify(jws.getSignature().decode());
            }
            return false;
        } catch (Exception e) {
            return false;
        }
    }

    static OctetKeyPair okp(Curve crv, KeyPair kp, String kid, KeyUse use, Algorithm alg) {
        OctetKeyPair.Builder b = new OctetKeyPair.Builder(crv, Base64URL.encode(tail32(kp.getPublic().getEncoded())))
            .keyID(kid).keyUse(use);
        if (alg != null) b.algorithm(alg);
        return b.build();
    }

    public static void main(String[] args) throws Exception {
        RSAKey rsa1 = new RSAKeyGenerator(2048).keyID("rsa-1").keyUse(KeyUse.SIGNATURE)
            .algorithm(JWSAlgorithm.RS256).generate();
        RSAKey rsa2 = new RSAKeyGenerator(2048).keyID("rsa-2").generate();
        RSAKey rsaEnc = new RSAKeyGenerator(2048).keyID("rsa-enc").keyUse(KeyUse.ENCRYPTION).generate();
        ECKey ec1 = new ECKeyGenerator(Curve.P_256).keyID("ec-1").keyUse(KeyUse.SIGNATURE)
            .algorithm(JWSAlgorithm.ES256).generate();
        ECKey ec384 = new ECKeyGenerator(Curve.P_384).keyID("ec-384").keyUse(KeyUse.SIGNATURE)
            .algorithm(JWSAlgorithm.ES384).generate();
        KeyPair ed = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
        OctetKeyPair ed1 = okp(Curve.Ed25519, ed, "ed-1", KeyUse.SIGNATURE, JWSAlgorithm.EdDSA);
        KeyPair x = KeyPairGenerator.getInstance("X25519").generateKeyPair();
        OctetKeyPair x1 = okp(Curve.X25519, x, "x-1", KeyUse.ENCRYPTION, null);

        JWKSet set = new JWKSet(List.of(rsa1.toPublicJWK(), rsa2.toPublicJWK(), rsaEnc.toPublicJWK(),
                                        ec1.toPublicJWK(), ec384.toPublicJWK(), ed1, x1));

        // name, token, note
        List<String[]> cases = new ArrayList<>();
        cases.add(new String[]{"rs256-kid", nimbusToken(JWSAlgorithm.RS256, "rsa-1", new RSASSASigner(rsa1)),
                               "RS256, kid of an RSA key with alg RS256"});
        cases.add(new String[]{"ps256-kid-no-alg", nimbusToken(JWSAlgorithm.PS256, "rsa-2", new RSASSASigner(rsa2)),
                               "PS256, kid of an RSA key without alg or use"});
        cases.add(new String[]{"es256-kid", nimbusToken(JWSAlgorithm.ES256, "ec-1", new ECDSASigner(ec1)),
                               "ES256, P-256 key"});
        cases.add(new String[]{"eddsa-kid", edToken("ed-1", ed.getPrivate()), "EdDSA, Ed25519 key"});
        cases.add(new String[]{"rs256-no-kid", nimbusToken(JWSAlgorithm.RS256, null, new RSASSASigner(rsa1)),
                               "no kid: every RSA signing key that allows RS256 is a candidate"});
        cases.add(new String[]{"rs256-no-kid-other-key", nimbusToken(JWSAlgorithm.RS256, null, new RSASSASigner(rsa2)),
                               "no kid, signed by the key without alg"});
        cases.add(new String[]{"rs256-kid-of-ec-key", nimbusToken(JWSAlgorithm.RS256, "ec-1", new RSASSASigner(rsa1)),
                               "kid names an EC key: kty does not fit RS256"});
        cases.add(new String[]{"rs256-enc-key", nimbusToken(JWSAlgorithm.RS256, "rsa-enc", new RSASSASigner(rsaEnc)),
                               "kid names a key with use enc"});
        cases.add(new String[]{"ps256-key-alg-rs256", nimbusToken(JWSAlgorithm.PS256, "rsa-1", new RSASSASigner(rsa1)),
                               "the key's alg is RS256, the token's PS256"});
        cases.add(new String[]{"es256-p384-key", nimbusToken(JWSAlgorithm.ES256, "ec-384", new ECDSASigner(ec1)),
                               "ES256 with the kid of a P-384 key"});
        cases.add(new String[]{"eddsa-x25519-key", edToken("x-1", ed.getPrivate()),
                               "EdDSA with the kid of an X25519 key"});
        cases.add(new String[]{"eddsa-kid-of-ec-key", edToken("ec-1", ed.getPrivate()),
                               "EdDSA with the kid of an EC key"});
        cases.add(new String[]{"hs256-public-key-as-secret", hmacToken("rsa-1", rsa1.toRSAPublicKey().getEncoded()),
                               "alg confusion: HS256 keyed with the RSA public key's DER"});
        cases.add(new String[]{"rs256-unknown-kid", nimbusToken(JWSAlgorithm.RS256, "rsa-9", new RSASSASigner(rsa1)),
                               "kid not in the set"});
        cases.add(new String[]{"rs256-wrong-signer", nimbusToken(JWSAlgorithm.RS256, "rsa-1", new RSASSASigner(rsa2)),
                               "kid rsa-1, signed by rsa-2"});

        List<Object> out = new ArrayList<>();
        for (String[] c : cases) {
            JWSObject jws = JWSObject.parse(c[1]);
            List<JWK> selected = new JWKSelector(JWKMatcher.forJWSHeader(jws.getHeader())).select(set);
            List<Object> kids = new ArrayList<>();
            boolean ok = false;
            for (JWK k : selected) {
                kids.add(k.getKeyID());
                ok |= verifies(jws, k);
            }
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("name", c[0]);
            m.put("note", c[2]);
            m.put("token", c[1]);
            m.put("selected", kids);
            m.put("expect", ok ? "ok" : "reject");
            out.add(m);
        }
        Map<String, Object> top = new LinkedHashMap<>();
        top.put("generator", "Nimbus JOSE+JWT " + JWSObject.class.getPackage().getImplementationVersion()
                + ", JDK " + System.getProperty("java.version"));
        top.put("now", NOW);
        top.put("issuer", "https://idp.example");
        top.put("client_id", "app");
        top.put("nonce", "n1");
        top.put("jwks", set.toJSONObject(true));
        top.put("cases", out);
        System.out.println(JSONObjectUtils.toJSONString(top));
    }
}
