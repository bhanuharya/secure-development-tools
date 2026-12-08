// Annotated tests for Java rules in rules/endpoint-facts/unsupported.yaml.
// ruleid: fact.unsupported.java.jaxrs
import jakarta.ws.rs.Path;
// ruleid: fact.unsupported.java.micronaut
import io.micronaut.http.annotation.Controller;
import io.grpc.ManagedChannelBuilder;
import io.grpc.ServerBuilder;

class UnsupportedJavaSample {
    void startServer() throws Exception {
        // ruleid: fact.unsupported.java.grpc
        ServerBuilder.forPort(9090).build().start();
    }

    void dialClient() {
        // ok: fact.unsupported.java.grpc
        ManagedChannelBuilder.forAddress("orders", 9090).build();
    }

    // ruleid: fact.unsupported.java.graphql
    @QueryMapping
    String order() {
        return "ok";
    }
}
