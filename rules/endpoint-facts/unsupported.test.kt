// Annotated tests for Kotlin rules in rules/endpoint-facts/unsupported.yaml.
// ruleid: fact.unsupported.kt.ktor
import io.ktor.server.routing.routing
// ruleid: fact.unsupported.kt.spring
import org.springframework.web.bind.annotation.GetMapping

// ok: fact.unsupported.kt.ktor
import io.ktor.client.HttpClient
