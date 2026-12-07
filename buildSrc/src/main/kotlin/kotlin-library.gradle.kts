package buildsrc.convention

plugins {
    id("buildsrc.convention.kotlin-jvm")
    `java-library`
}

dependencies {
    testImplementation(kotlin("test"))
}
