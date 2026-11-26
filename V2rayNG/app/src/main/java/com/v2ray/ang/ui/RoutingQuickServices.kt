package com.v2ray.ang.ui

import androidx.annotation.DrawableRes
import androidx.annotation.StringRes
import com.v2ray.ang.R

/**
 * The popular services in Rules → Простые, in sections. [code] is the geosite category (every one
 * exists in v2fly/domain-list-community, which the offered geo sources build on; GeoRuleGuard
 * drops a code a user's file lacks). Codes stay upper case: picks are stored as "geosite:CODE".
 * Only what people use on a phone (no desktop launchers or tools).
 * Icons: Simple Icons (CC0) and Bootstrap Icons (MIT), see third_party/README.md.
 */
object RoutingQuickServices {

    data class Service(val code: String, val name: String, @DrawableRes val icon: Int)

    data class Section(@StringRes val title: Int, val services: List<Service>)

    val sections = listOf(
        Section(
            R.string.routing_quick_group_ai,
            listOf(
                Service("OPENAI", "ChatGPT", R.drawable.ic_svc_openai),
                Service("ANTHROPIC", "Claude", R.drawable.ic_svc_anthropic),
                Service("GOOGLE-GEMINI", "Gemini", R.drawable.ic_svc_google_gemini),
                Service("PERPLEXITY", "Perplexity", R.drawable.ic_svc_perplexity),
                Service("ELEVENLABS", "ElevenLabs", R.drawable.ic_svc_elevenlabs),
            ),
        ),
        Section(
            R.string.routing_quick_group_social,
            listOf(
                Service("YOUTUBE", "YouTube", R.drawable.ic_svc_youtube),
                Service("TELEGRAM", "Telegram", R.drawable.ic_svc_telegram),
                Service("WHATSAPP", "WhatsApp", R.drawable.ic_svc_whatsapp),
                Service("DISCORD", "Discord", R.drawable.ic_svc_discord),
                Service("INSTAGRAM", "Instagram", R.drawable.ic_svc_instagram),
                Service("FACEBOOK", "Facebook", R.drawable.ic_svc_facebook),
                Service("TWITTER", "X", R.drawable.ic_svc_twitter),
                Service("TIKTOK", "TikTok", R.drawable.ic_svc_tiktok),
                Service("THREADS", "Threads", R.drawable.ic_svc_threads),
                Service("REDDIT", "Reddit", R.drawable.ic_svc_reddit),
                Service("LINKEDIN", "LinkedIn", R.drawable.ic_svc_linkedin),
                Service("SIGNAL", "Signal", R.drawable.ic_svc_signal),
                Service("VIBER", "Viber", R.drawable.ic_svc_viber),
                Service("PINTEREST", "Pinterest", R.drawable.ic_svc_pinterest),
                Service("QUORA", "Quora", R.drawable.ic_svc_quora),
            ),
        ),
        Section(
            R.string.routing_quick_group_media,
            listOf(
                Service("NETFLIX", "Netflix", R.drawable.ic_svc_netflix),
                Service("SPOTIFY", "Spotify", R.drawable.ic_svc_spotify),
                Service("TWITCH", "Twitch", R.drawable.ic_svc_twitch),
                Service("SOUNDCLOUD", "SoundCloud", R.drawable.ic_svc_soundcloud),
                Service("PATREON", "Patreon", R.drawable.ic_svc_patreon),
                Service("MEDIUM", "Medium", R.drawable.ic_svc_medium),
            ),
        ),
        Section(
            R.string.routing_quick_group_games,
            listOf(
                Service("SUPERCELL", "Supercell", R.drawable.ic_svc_supercell),
                Service("STEAM", "Steam", R.drawable.ic_svc_steam),
                Service("EPICGAMES", "Epic Games", R.drawable.ic_svc_epicgames),
                Service("ROBLOX", "Roblox", R.drawable.ic_svc_roblox),
                Service("PLAYSTATION", "PlayStation", R.drawable.ic_svc_playstation),
                Service("XBOX", "Xbox", R.drawable.ic_svc_xbox),
                Service("NINTENDO", "Nintendo", R.drawable.ic_svc_nintendo),
                Service("RIOT", "Riot Games", R.drawable.ic_svc_riot),
                Service("EA", "EA", R.drawable.ic_svc_ea),
            ),
        ),
        Section(
            R.string.routing_quick_group_work,
            listOf(
                Service("GITHUB", "GitHub", R.drawable.ic_svc_github),
                Service("NOTION", "Notion", R.drawable.ic_svc_notion),
                Service("FIGMA", "Figma", R.drawable.ic_svc_figma),
            ),
        ),
    )

    val all: List<Service> = sections.flatMap { it.services }
}
