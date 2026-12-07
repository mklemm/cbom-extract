plugins {
    id("buildsrc.convention.kotlin-library")
    alias(libs.plugins.kotlinPluginSerialization)
}

description = "Build-tool-independent bytecode analysis contracts"

dependencies {
    api(libs.kotlinxSerializationCore)
}
