plugins {
    id("buildsrc.convention.kotlin-library")
}

description = "Bouncy Castle cryptographic API knowledge base"

dependencies {
    api(project(":crypto-rules-api"))
}
