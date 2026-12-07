plugins {
    id("buildsrc.convention.kotlin-library")
}

description = "JCA and JCE cryptographic API knowledge base"

dependencies {
    api(project(":crypto-rules-api"))
}
