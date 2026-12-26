const SITE = "https://safecheck-4hvp.onrender.com/"; // change to your live address after deploying

chrome.runtime.onInstalled.addListener(() => {
  chrome.contextMenus.create({ id: "safecheck", title: "Check with SafeCheck", contexts: ["link"] });
});

chrome.contextMenus.onClicked.addListener(info => {
  chrome.tabs.create({ url: `${SITE}?url=${encodeURIComponent(info.linkUrl)}` });
});
