import { useEffect, useState } from 'react';

export const SECTION_IDS = ['hero', 'keystroke', 'abac', 'risk'];

/**
 * Single IntersectionObserver across all four sections.
 * Updates React state only when the dominant section changes.
 */
export function useActiveSection(sectionIds = SECTION_IDS) {
  const [activeSection, setActiveSection] = useState(sectionIds[0] || 'hero');

  useEffect(() => {
    if (typeof window === 'undefined') return undefined;

    const elements = sectionIds
      .map((id) => document.getElementById(id))
      .filter(Boolean);

    if (elements.length === 0) return undefined;

    const ratios = new Map();
    elements.forEach((el) => ratios.set(el.id, 0));

    const applyActiveAttribute = (currentId) => {
      elements.forEach((el) => {
        el.setAttribute('data-active-section', el.id === currentId ? 'true' : 'false');
      });
    };

    applyActiveAttribute(sectionIds[0]);

    const observer = new IntersectionObserver(
      (entries) => {
        entries.forEach((entry) => {
          ratios.set(entry.target.id, entry.isIntersecting ? entry.intersectionRatio : 0);
        });

        let bestId = null;
        let bestScore = -1;

        elements.forEach((el) => {
          const ratio = ratios.get(el.id) || 0;
          if (ratio <= 0.04) return;

          const rect = el.getBoundingClientRect();
          const viewportCenter = window.innerHeight * 0.5;
          const elCenter = rect.top + rect.height * 0.5;
          const centerProximity = Math.max(
            0,
            1 - Math.abs(viewportCenter - elCenter) / (window.innerHeight * 0.9)
          );
          const score = ratio * 1.4 + centerProximity * 0.35;

          if (score > bestScore) {
            bestScore = score;
            bestId = el.id;
          }
        });

        if (bestId) {
          setActiveSection((prev) => {
            if (prev === bestId) return prev;
            applyActiveAttribute(bestId);
            return bestId;
          });
        }
      },
      {
        threshold: [0.05, 0.25, 0.5, 0.75],
        rootMargin: '-12% 0px -12% 0px',
      }
    );

    elements.forEach((el) => observer.observe(el));

    return () => observer.disconnect();
  }, [sectionIds]);

  return activeSection;
}

export default useActiveSection;
