plugins {
    id("buildsrc.convention.kotlin-library")
}

description = "Normalized cryptographic assets, uncertainty, and provenance"

dependencies {
    api(project(":analysis-api"))
}
