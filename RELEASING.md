# Publish CBOM Extract

Use JDK 25 or later and run these commands from the repository root. Set `release_version` to the intended non-SNAPSHOT version. Use the same version for both repositories.

## Maven Central

```sh
./gradlew check
./gradlew --no-configuration-cache -PcbomVersion="$release_version" jreleaserDeploy --dryrun
```

JReleaser rebuilds the staging directory at `build/staging-deploy/<version>/`, validates the publication metadata and prepares the signed bundle. The bundle contains the Maven plugin (`net.codesup.cbom:cbom-extract-maven-plugin`) and the libraries shared by both plugins. Each binary publication includes sources and Dokka API documentation. Use `stageMavenCentral` to stage the unsigned artifacts on their own.

After reviewing the version and the staged artifacts, publish through the Central Portal:

```sh
./gradlew --no-configuration-cache -PcbomVersion="$release_version" jreleaserDeploy
```

JReleaser uses the same credential sources as the sibling builds. Set `JRELEASER_MAVENCENTRAL_USERNAME`, `JRELEASER_MAVENCENTRAL_PASSWORD`, and `JRELEASER_GPG_PASSPHRASE` in the environment or `~/.jreleaser/config.toml`. GPG file-mode signing reads `~/.gnupg/public.pgp` and `~/.gnupg/private.pgp`. The Central account must have publishing access to `net.codesup.cbom` or its parent namespace. The Central workflow skips Git tags and GitHub releases.

## Gradle Plugin Portal

Gradle's `publishPlugins` task publishes the `net.codesup.cbom` plugin implementation and its marker. It uses `gradle.publish.key` and `gradle.publish.secret` from `~/.gradle/gradle.properties`, or `GRADLE_PUBLISH_KEY` and `GRADLE_PUBLISH_SECRET` from the environment.

Validate the plugin publication:

```sh
./gradlew -PcbomVersion="$release_version" :gradle-plugin:publishPlugins --validate-only
```

Once the shared libraries for this version are visible in Maven Central, submit the Gradle plugin:

```sh
./gradlew -PcbomVersion="$release_version" :gradle-plugin:publishPlugins
```

The first submission goes through Portal review. After approval, consumers can use the `plugins` block with ID `net.codesup.cbom` and the released version. Builds with custom `pluginManagement.repositories` can include both `gradlePluginPortal()` for the plugin and `mavenCentral()` for its library dependencies.
