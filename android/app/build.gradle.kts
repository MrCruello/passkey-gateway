plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.plugin.compose")
}

// Release builds pass -Pversion=v1.2.3; others are marked as development builds.
val release = Regex("""v(\d+)\.(\d+)\.(\d+)""").matchEntire(project.version.toString())
val key: String? = System.getenv("ANDROID_KEYSTORE")

android {
    namespace = "io.github.mrcruello.passkeygateway"
    compileSdk {
        version = release(37) { minorApiLevel = 2 }
    }
    ndkVersion = "30.0.16248370"

    defaultConfig {
        applicationId = "io.github.mrcruello.passkeygateway"
        minSdk = 28
        // From 37, reaching applications on the local network needs a permission of its own.
        targetSdk = 36
        versionName = release?.value ?: "dev"
        versionCode = release?.destructured?.let { (a, b, c) -> a.toInt() * 1_000_000 + b.toInt() * 1_000 + c.toInt() } ?: 1
        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
    }
    signingConfigs {
        if (key != null) create("release") {
            storeFile = file(key)
            storePassword = System.getenv("ANDROID_KEYSTORE_PASSWORD")
            keyAlias = "passkey-gateway"
            keyPassword = System.getenv("ANDROID_KEYSTORE_PASSWORD")
        }
    }
    buildTypes {
        release {
            // Not minified, so that the emulator tests cover the same code.
            isMinifyEnabled = false
            signingConfig = signingConfigs.findByName("release")
            ndk { abiFilters += "arm64-v8a" }
        }
    }
    buildFeatures {
        compose = true
        buildConfig = true
    }
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    lint {
        abortOnError = true
    }
}

dependencies {
    implementation(files("libs/gateway.aar"))
    implementation(platform("androidx.compose:compose-bom:2026.12.00"))
    implementation("androidx.compose.material3:material3")
    implementation("androidx.activity:activity-compose:1.13.1")
    implementation("androidx.core:core-ktx:1.20.0")
    implementation("androidx.browser:browser:1.10.0")
    androidTestImplementation(platform("androidx.compose:compose-bom:2026.12.00"))
    androidTestImplementation("androidx.compose.ui:ui-test-junit4")
    androidTestImplementation("androidx.test.ext:junit:1.3.0")
    androidTestImplementation("androidx.test:runner:1.7.0")
    debugImplementation("androidx.compose.ui:ui-test-manifest")
}
