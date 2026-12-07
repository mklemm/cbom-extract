plugins {
    id("buildsrc.convention.kotlin-library")
}

description = "Cryptographic API rule contracts and normalization"

dependencies {
    api(project(":analysis-api"))
    api(project(":crypto-model"))
}
