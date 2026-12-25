@file:OptIn(androidx.compose.material3.ExperimentalMaterial3ExpressiveApi::class)

package dev.cluvex.zedsecure.ui.settings

import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.core.animateDpAsState
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.scaleIn
import androidx.compose.animation.scaleOut
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.offset
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.selection.selectableGroup
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.ripple
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.graphics.lerp
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import dev.cluvex.zedsecure.domain.model.AppDesign
import dev.cluvex.zedsecure.shared.resources.Res
import dev.cluvex.zedsecure.shared.resources.*
import dev.cluvex.zedsecure.ui.noir.Noir
import dev.cluvex.zedsecure.ui.noir.NoirSettingsDesignPreview
import dev.cluvex.zedsecure.ui.noir.NoirType
import dev.cluvex.zedsecure.ui.noir.noirPress
import dev.cluvex.zedsecure.ui.noir.rememberNoirHaptics
import dev.cluvex.zedsecure.ui.bento.BentoDesignPreview
import dev.cluvex.zedsecure.ui.glass.GlassDesignPreview
import androidx.compose.foundation.layout.fillMaxSize
import org.jetbrains.compose.resources.painterResource
import org.jetbrains.compose.resources.stringResource

@Composable
fun AppDesignPicker(selected: AppDesign, onSelect: (AppDesign) -> Unit) {
    if (Noir.active) {
        NoirDesignPicker(selected, onSelect)
        return
    }
    if (dev.cluvex.zedsecure.ui.glass.Glass.active) {
        GlassDesignPicker(selected, onSelect)
        return
    }
    SettingsSegment {
        Column(Modifier.fillMaxWidth().padding(top = 14.dp, bottom = 16.dp)) {
            Column(Modifier.padding(horizontal = 16.dp)) {
                Text(
                    stringResource(Res.string.home_design_title),
                    style = MaterialTheme.typography.bodyLargeEmphasized,
                    color = MaterialTheme.colorScheme.onSurface,
                )
                Spacer(Modifier.height(2.dp))
                Text(
                    stringResource(Res.string.home_design_sub),
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
            Spacer(Modifier.height(14.dp))
            BoxWithConstraints(Modifier.fillMaxWidth()) {
                val cardWidth = maxOf(72.dp, (maxWidth - 56.dp) / 5)
                Row(
                    Modifier
                        .fillMaxWidth()
                        .horizontalScroll(rememberScrollState())
                        .selectableGroup()
                        .padding(horizontal = 12.dp),
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    DesignCard(stringResource(Res.string.home_design_bento), selected == AppDesign.Bento, Modifier.width(cardWidth), { onSelect(AppDesign.Bento) }) { BentoDesignPreview() }
                    DesignCard(stringResource(Res.string.home_design_pixel), selected == AppDesign.Pixel, Modifier.width(cardWidth), { onSelect(AppDesign.Pixel) }) { SimpleDesignPreview(pixel = true) }
                    DesignCard(stringResource(Res.string.home_design_old), selected == AppDesign.Old, Modifier.width(cardWidth), { onSelect(AppDesign.Old) }) { SimpleDesignPreview(pixel = false) }
                    DesignCard(stringResource(Res.string.glass_design_name), selected == AppDesign.Glass, Modifier.width(cardWidth), { onSelect(AppDesign.Glass) }) { GlassDesignPreview() }
                    DesignCard(stringResource(Res.string.noir_settings_design_name), selected == AppDesign.Noir, Modifier.width(cardWidth), { onSelect(AppDesign.Noir) }) { NoirSettingsDesignPreview() }
                }
            }
        }
    }
}

@Composable
private fun DesignCard(
    name: String,
    selected: Boolean,
    modifier: Modifier,
    onClick: () -> Unit,
    preview: @Composable () -> Unit,
) {
    val cs = MaterialTheme.colorScheme
    val corner by animateDpAsState(if (selected) 32.dp else 20.dp, MaterialTheme.motionScheme.fastSpatialSpec(), label = "design-corner")
    val shape = RoundedCornerShape(corner)
    Column(modifier, horizontalAlignment = Alignment.CenterHorizontally) {
        Box(
            Modifier
                .fillMaxWidth()
                .height(150.dp)
                .clip(shape)
                .background(cs.surface)
                .border(if (selected) 3.dp else 1.dp, if (selected) cs.primary else cs.outlineVariant, shape)
                .selectable(
                    selected = selected,
                    interactionSource = remember { MutableInteractionSource() },
                    indication = ripple(),
                    role = Role.RadioButton,
                    onClick = onClick,
                ),
        ) {
            preview()
            androidx.compose.animation.AnimatedVisibility(
                visible = selected,
                enter = scaleIn(MaterialTheme.motionScheme.fastSpatialSpec()),
                exit = scaleOut(MaterialTheme.motionScheme.fastSpatialSpec()),
                modifier = Modifier.align(Alignment.TopEnd).offset(x = (-10).dp, y = 10.dp),
            ) {
                Box(
                    Modifier.size(26.dp).clip(CircleShape).background(cs.primary),
                    contentAlignment = Alignment.Center,
                ) {
                    Icon(
                        painterResource(Res.drawable.ic_check),
                        contentDescription = null,
                        tint = cs.onPrimary,
                        modifier = Modifier.size(16.dp),
                    )
                }
            }
        }
        Spacer(Modifier.height(8.dp))
        Text(
            name,
            style = MaterialTheme.typography.labelLarge,
            fontWeight = if (selected) FontWeight.Bold else FontWeight.Normal,
            color = if (selected) cs.primary else cs.onSurfaceVariant,
        )
    }
}

@Composable
private fun GlassDesignPicker(selected: AppDesign, onSelect: (AppDesign) -> Unit) {
    NoirDesignPicker(selected, onSelect)
}

@Composable
private fun NoirDesignPicker(selected: AppDesign, onSelect: (AppDesign) -> Unit) {
    val items = listOf(
        AppDesign.Bento to Res.string.home_design_bento,
        AppDesign.Pixel to Res.string.home_design_pixel,
        AppDesign.Old to Res.string.home_design_old,
        AppDesign.Glass to Res.string.glass_design_name,
        AppDesign.Noir to Res.string.noir_settings_design_name,
    )
    SettingsSegment {
        Row(
            Modifier
                .fillMaxWidth()
                .horizontalScroll(rememberScrollState())
                .selectableGroup()
                .padding(horizontal = 14.dp, vertical = 16.dp),
            horizontalArrangement = Arrangement.spacedBy(10.dp),
        ) {
            items.forEach { (design, label) ->
                NoirDesignCard(stringResource(label), selected == design, { onSelect(design) }) {
                    when (design) {
                        AppDesign.Bento -> BentoDesignPreview()
                        AppDesign.Pixel -> SimpleDesignPreview(pixel = true)
                        AppDesign.Old -> SimpleDesignPreview(pixel = false)
                        AppDesign.Glass -> GlassDesignPreview()
                        AppDesign.Noir -> NoirSettingsDesignPreview()
                    }
                }
            }
        }
    }
}

@Composable
private fun NoirDesignCard(name: String, selected: Boolean, onClick: () -> Unit, preview: @Composable () -> Unit) {
    val c = Noir.colors
    val haptics = rememberNoirHaptics()
    val interaction = remember { MutableInteractionSource() }
    val ring by animateFloatAsState(if (selected) 1f else 0f, Noir.motion.bouncy(), label = "noir-design-ring")
    val r = ring.coerceIn(0f, 1f)
    val outer = Noir.corner * 0.62f
    val gap = (r * 4f).dp
    Column(
        Modifier
            .width(92.dp)
            .noirPress(interaction)
            .selectable(selected, interaction, null, true, Role.RadioButton) {
                if (!selected) haptics.tick()
                onClick()
            },
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.spacedBy(8.dp),
    ) {
        Box(
            Modifier
                .fillMaxWidth()
                .height(164.dp)
                .graphicsLayer {
                    val scale = 0.97f + 0.03f * ring
                    scaleX = scale
                    scaleY = scale
                }
                .border((1f + r).dp, lerp(c.line2, c.accent, r), RoundedCornerShape(outer))
                .padding(gap)
                .clip(RoundedCornerShape((outer - gap).coerceAtLeast(0.dp)))
                .background(c.ground),
        ) {
            preview()
        }
        Text(
            name,
            style = NoirType.label(13.sp, if (selected) FontWeight.Bold else FontWeight.Medium),
            color = lerp(c.text2, c.text, r),
            maxLines = 1,
            overflow = TextOverflow.Ellipsis,
        )
    }
}


@Composable
private fun SimpleDesignPreview(pixel: Boolean) {
    val cs = MaterialTheme.colorScheme
    Column(
        Modifier.fillMaxSize().padding(8.dp),
        verticalArrangement = Arrangement.spacedBy(5.dp),
    ) {
        Box(Modifier.size(width = 40.dp, height = 9.dp).clip(RoundedCornerShape(if (pixel) 9.dp else 3.dp)).background(cs.onSurface.copy(alpha = 0.8f)))
        Box(
            Modifier.fillMaxWidth().height(44.dp)
                .clip(RoundedCornerShape(if (pixel) 22.dp else 8.dp))
                .background(cs.primaryContainer),
            contentAlignment = Alignment.Center,
        ) {
            Box(Modifier.size(if (pixel) 26.dp else 20.dp).clip(CircleShape).background(cs.primary))
        }
        repeat(2) {
            Box(Modifier.fillMaxWidth().height(16.dp).clip(RoundedCornerShape(if (pixel) 8.dp else 4.dp)).background(cs.surfaceVariant))
        }
        Box(Modifier.fillMaxWidth().height(18.dp).clip(RoundedCornerShape(if (pixel) 9.dp else 4.dp)).background(cs.secondaryContainer))
    }
}
