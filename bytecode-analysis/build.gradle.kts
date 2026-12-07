plugins {
    id("buildsrc.convention.kotlin-library")
}

description = "ASM-backed bytecode analysis and abstract interpretation"

dependencies {
    api(project(":analysis-api"))
    implementation(libs.asm.core)
    implementation(libs.asm.tree)
    implementation(libs.asm.analysis)
}
